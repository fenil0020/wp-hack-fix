import datetime

with open("audit-server-executed.log", "w") as f:
    f.write(f"AUDIT SERVER STARTED AT: {datetime.datetime.now()}\n")
    f.write(f"File: {__file__}\n")

#!/usr/bin/env python3
"""
WordPress Security Audit System - Simple Web Interface
No external dependencies - uses only Python standard library
Works with Python 3.13+
"""

import sys

print(f"\n{'=' * 70}")
print(f"🐍 SERVER USING PYTHON: {sys.executable}")
print(f"   Version: {sys.version}")
print(f"{'=' * 70}\n")

import http.server
import json
import os
import re
import shutil
import socketserver
import subprocess
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import webbrowser
import signal
import secrets
import hmac
from datetime import datetime
from pathlib import Path

# Import new reliable audit orchestrator
try:
    from audit_orchestrator import AuditOrchestrator
    from claude_api_client import BudgetExceededError

    ORCHESTRATOR_AVAILABLE = True
    print("✅ Audit orchestrator loaded successfully")
    print("🔧 RUNNING PATCHED VERSION WITH pathlib.Path WORKAROUND")
except Exception as e:
    ORCHESTRATOR_AVAILABLE = False
    print(f"⚠️  Audit orchestrator not available: {type(e).__name__}: {e}")
    print("   Falling back to bash scripts")

PORT = int(os.environ.get("PORT", 5000))
UPLOAD_FOLDER = os.environ.get("UPLOAD_FOLDER", "uploads")
JOBS_FILE = os.environ.get("JOBS_FILE", "jobs.json")  # Persistent storage for jobs
TEST_MODE = os.environ.get("TEST_MODE", "0") == "1"
DEBUG_MODE = os.environ.get("DEBUG", "0") == "1"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Global state
audit_jobs = {}
job_id_counter = 0

# === Rate Limiting ===
from collections import defaultdict
_rate_limit_store = defaultdict(list)  # {endpoint_key: [timestamp, ...]}
WPSCAN_RATE_LIMIT = 25  # max requests per window
WPSCAN_RATE_WINDOW = 60  # seconds

def _check_rate_limit(key: str, max_requests: int = WPSCAN_RATE_LIMIT, window: int = WPSCAN_RATE_WINDOW) -> bool:
    """Return True if request is allowed, False if rate limited."""
    now = time.time()
    # Prune old entries
    _rate_limit_store[key] = [t for t in _rate_limit_store[key] if now - t < window]
    if len(_rate_limit_store[key]) >= max_requests:
        return False
    _rate_limit_store[key].append(now)
    return True

# === Audit Timeout ===
AUDIT_TIMEOUT_SECONDS = int(os.environ.get("AUDIT_TIMEOUT", 7200))  # 2 hours default

# === Authentication ===
AUTH_TOKEN = None

def _load_or_generate_auth_token():
    """Load auth token from config.json or generate a new one."""
    global AUTH_TOKEN
    config_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'config.json')

    # Try loading existing token from config
    if os.path.exists(config_path):
        try:
            with open(config_path, 'r') as f:
                config = json.load(f)
            if config.get('auth_token'):
                AUTH_TOKEN = config['auth_token']
                return
        except Exception:
            pass

    # Generate new token
    AUTH_TOKEN = secrets.token_urlsafe(32)

    # Persist to config.json
    try:
        config = {}
        if os.path.exists(config_path):
            with open(config_path, 'r') as f:
                config = json.load(f)
        config['auth_token'] = AUTH_TOKEN
        with open(config_path, 'w') as f:
            json.dump(config, f, indent=2)
    except Exception:
        pass

if not TEST_MODE:
    _load_or_generate_auth_token()

# Load WPScan API key from config (moved from client-side for security)
WPSCAN_API_KEY = None
def _load_wpscan_key():
    global WPSCAN_API_KEY
    config_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'config.json')
    if os.path.exists(config_path):
        try:
            with open(config_path, 'r') as f:
                config = json.load(f)
            WPSCAN_API_KEY = config.get('wpscan_api_key')
        except Exception:
            pass

if not TEST_MODE:
    _load_wpscan_key()


def save_jobs():
    """Save all jobs to disk"""
    jobs_data = {
        "jobs": {job_id: job.to_dict() for job_id, job in audit_jobs.items()},
        "counter": job_id_counter,
    }
    with open(JOBS_FILE, "w") as f:
        json.dump(jobs_data, f, indent=2)


def load_jobs():
    """Load jobs from disk on startup"""
    global audit_jobs, job_id_counter
    if os.path.exists(JOBS_FILE):
        try:
            with open(JOBS_FILE, "r") as f:
                jobs_data = json.load(f)

            job_id_counter = jobs_data.get("counter", 0)

            # Reconstruct job objects from saved data
            for job_id, job_dict in jobs_data.get("jobs", {}).items():
                job = AuditJob(job_id, job_dict["client_name"], "")
                job.status = job_dict["status"]
                job.progress = job_dict["progress"]
                job.current_stage = job_dict["current_stage"]
                job.logs = job_dict["logs"]
                job.error = job_dict.get("error")
                job.report_path = job_dict.get("report_path")
                job.reports_dir = job_dict.get("reports_dir")
                job.can_resume = job_dict.get("can_resume", False)
                job.completed_stages = job_dict.get("completed_stages", [])
                job.fix_history = job_dict.get("fix_history", [])
                job.last_fix_session = job_dict.get("last_fix_session")
                # Preserve original claude_mode and api_cost from when job ran
                job.claude_mode = job_dict.get("claude_mode", "cli")
                job.api_cost = job_dict.get("api_cost", 0.0)
                if job_dict.get("start_time"):
                    job.start_time = datetime.fromisoformat(job_dict["start_time"])
                if job_dict.get("end_time"):
                    job.end_time = datetime.fromisoformat(job_dict["end_time"])

                # Reconstruct wordpress_path from client_name
                # Pattern: client-sites/{client_name}/wordpress
                script_dir = Path(__file__).parent
                wp_path = script_dir / "client-sites" / job.client_name / "wordpress"
                if wp_path.exists():
                    job.wordpress_path = str(wp_path)
                else:
                    # Try without /wordpress suffix
                    wp_path = script_dir / "client-sites" / job.client_name
                    if wp_path.exists():
                        job.wordpress_path = str(wp_path)

                audit_jobs[job_id] = job

            print(f"✓ Loaded {len(audit_jobs)} jobs from disk")
        except Exception as e:
            print(f"⚠ Could not load jobs: {e}")


class AuditJob:
    def __init__(self, job_id, client_name, zip_path):
        self.job_id = job_id
        self.client_name = client_name
        self.zip_path = zip_path
        self.status = "queued"
        self.progress = 0
        self.current_stage = ""
        self.logs = []
        self.start_time = datetime.now()
        self.end_time = None
        self.error = None
        self.report_path = None
        self.wordpress_path = None
        self.reports_dir = None
        self.completed_stages = []  # Track which stages completed
        self.fix_history = []  # Track all fix sessions
        self.last_fix_session = None  # Most recent fix results
        self.checkpoint_file = None  # Path to checkpoint JSON
        self.can_resume = False  # Whether this job can be resumed
        self.process = None  # Process handle for running audit
        self.cancelled = False  # Whether audit was cancelled

        # Load Claude mode from config
        self.claude_mode = "cli"  # Default to CLI
        self.api_cost = 0.0  # Track API cost in USD
        try:
            config_path = os.path.join(os.path.dirname(__file__), "config.json")
            if os.path.exists(config_path):
                with open(config_path, "r") as f:
                    config = json.load(f)
                    self.claude_mode = config.get("claude_mode", "cli")
        except Exception:
            pass

    def save_checkpoint(self):
        """Save checkpoint to allow resume later"""
        if not self.checkpoint_file:
            checkpoint_dir = os.path.join("checkpoints", self.job_id)
            os.makedirs(checkpoint_dir, exist_ok=True)
            self.checkpoint_file = os.path.join(checkpoint_dir, "checkpoint.json")

        checkpoint_data = {
            "job_id": self.job_id,
            "client_name": self.client_name,
            "wordpress_path": self.wordpress_path,
            "reports_dir": self.reports_dir,
            "completed_stages": self.completed_stages,
            "status": self.status,
            "progress": self.progress,
            "current_stage": self.current_stage,
            "timestamp": datetime.now().isoformat(),
            "claude_mode": self.claude_mode,
            "api_cost": self.api_cost,
        }

        with open(self.checkpoint_file, "w") as f:
            json.dump(checkpoint_data, f, indent=2)

        self.can_resume = True

    @staticmethod
    def load_checkpoint(job_id):
        """Load checkpoint if exists"""
        checkpoint_file = os.path.join("checkpoints", job_id, "checkpoint.json")
        if not os.path.exists(checkpoint_file):
            return None

        with open(checkpoint_file, "r") as f:
            return json.load(f)

    def to_dict(self):
        return {
            "job_id": self.job_id,
            "client_name": self.client_name,
            "status": self.status,
            "progress": self.progress,
            "current_stage": self.current_stage,
            "logs": self.logs[-50:],
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "error": self.error,
            "report_path": self.report_path,
            "reports_dir": self.reports_dir,
            "claude_mode": self.claude_mode,
            "api_cost": self.api_cost,
            "can_resume": self.can_resume,
            "completed_stages": self.completed_stages,
            "fix_history": self.fix_history,
            "last_fix_session": self.last_fix_session,
        }


def extract_backup_python(zip_path, extract_to, job):
    """Extract backup using Python's zipfile (more reliable on Windows)"""
    zip_path = Path(zip_path)
    extract_to = Path(extract_to)
    extract_to.mkdir(parents=True, exist_ok=True)

    try:
        if zip_path.suffix == ".zip":
            job.logs.append("📦 Opening ZIP archive...")
            with zipfile.ZipFile(zip_path, "r") as zip_ref:
                members = zip_ref.namelist()
                total_files = len(members)
                job.logs.append(f"Found {total_files} files in archive")

                extracted = 0
                for member in members:
                    zip_ref.extract(member, extract_to)
                    extracted += 1

                    # Update progress every 100 files
                    if extracted % 100 == 0:
                        progress = int((extracted / total_files) * 100)
                        job.logs.append(
                            f"Extracted {extracted}/{total_files} files ({progress}%)"
                        )

                job.logs.append(f"✓ Extracted all {total_files} files")
                return True

        elif zip_path.suffix in [".tar", ".gz", ".tgz"] or ".tar." in zip_path.name:
            job.logs.append("📦 Opening TAR archive...")

            # Try Python tarfile first
            try:
                with tarfile.open(zip_path, "r:*") as tar_ref:
                    members = tar_ref.getmembers()
                    total_files = len(members)
                    job.logs.append(f"Found {total_files} files in archive")

                    extracted = 0
                    for member in members:
                        tar_ref.extract(member, extract_to, filter='data')
                        extracted += 1

                        if extracted % 100 == 0:
                            progress = int((extracted / total_files) * 100)
                            job.logs.append(
                                f"Extracted {extracted}/{total_files} files ({progress}%)"
                            )

                    job.logs.append(f"✓ Extracted all {total_files} files")
                    return True

            except Exception as py_error:
                # Python tarfile failed, try system tar command
                job.logs.append(f"⚠️ Python extraction failed: {str(py_error)}")
                job.logs.append("🔄 Trying system tar command...")

                try:
                    # Use system tar (Git Bash includes tar on Windows)
                    import subprocess

                    # Try to extract with tar command
                    cmd = ["tar", "-xzf", str(zip_path), "-C", str(extract_to)]
                    result = subprocess.run(
                        cmd, capture_output=True, text=True, timeout=300
                    )

                    if result.returncode == 0:
                        job.logs.append("✓ System tar extraction successful!")

                        # Count extracted files
                        total_files = sum(
                            1 for _ in extract_to.rglob("*") if _.is_file()
                        )
                        job.logs.append(f"✓ Extracted {total_files} files")
                        return True
                    else:
                        job.logs.append(f"✗ System tar failed: {result.stderr}")
                        raise Exception(f"Both Python and system tar failed")

                except Exception as tar_error:
                    job.logs.append(f"✗ System tar error: {str(tar_error)}")
                    raise Exception(f"Extraction failed: {str(py_error)}")
        else:
            job.logs.append(f"✗ Unsupported file format: {zip_path.suffix}")
            return False

    except Exception as e:
        job.logs.append(f"✗ Extraction error: {str(e)}")
        return False


def run_audit_with_orchestrator(job, wp_dir, script_dir):
    """Run audit using the reliable dual-scan orchestrator"""
    try:
        job.current_stage = "Initializing dual-scan audit..."
        job.progress = 45
        save_jobs()

        # Initialize orchestrator
        orchestrator = AuditOrchestrator(
            wordpress_path=str(wp_dir), client_name=job.client_name
        )

        job.logs.append(
            "🔄 Starting HYBRID triple-scan strategy: Semgrep SAST + 2x Claude AI"
        )
        job.logs.append(
            "📊 Multi-layer detection: Semgrep (pattern-based) + Claude Sonnet 4.5 (AI)"
        )
        job.logs.append(
            "💡 3-layer approach: SAST (fast patterns) + Dual AI (deep analysis)"
        )

        # Run the orchestrator with progress callback
        def progress_callback(stage, progress_pct, message):
            job.current_stage = f"{stage}: {message}"
            job.progress = min(45 + int(progress_pct * 0.5), 95)  # 45-95%
            job.logs.append(f"[{progress_pct}%] {message}")
            save_jobs()

        # Cancellation check callback
        def cancellation_check():
            """Return True if job was cancelled"""
            return job.cancelled

        results = orchestrator.run_triple_scan_audit(
            progress_callback=progress_callback, cancellation_check=cancellation_check
        )

        # Check if successful
        if results.get("success"):
            job.progress = 100
            job.current_stage = "Audit completed successfully!"
            job.status = "completed"

            # Update API cost tracking
            job.api_cost = results.get("total_cost", 0.0)

            # Log results
            job.logs.append("=" * 60)
            job.logs.append("✅ AUDIT COMPLETE - HYBRID SAST + AI STRATEGY")
            job.logs.append("=" * 60)
            job.logs.append(f"📁 Reports: {results['reports_dir']}")
            job.logs.append(
                f"🔍 Total AI Issues: {results.get('total_issues_found', results.get('total_issues', 0))}"
            )
            job.logs.append(
                f"💰 AI Cost: ${results['total_cost']:.4f} | SAST Cost: $0.00"
            )
            job.logs.append(f"⏱️ Duration: {results['duration']:.1f}s")
            job.logs.append("")
            job.logs.append("📊 Scan Breakdown:")

            # Semgrep findings
            if results.get("semgrep_success"):
                semgrep_counts = results.get("semgrep_severity_counts", {})
                job.logs.append(
                    f"   • SAST (Semgrep): {results.get('semgrep_findings', 0)} pattern-based findings"
                )
                job.logs.append(f"     - Critical: {semgrep_counts.get('ERROR', 0)}")
                job.logs.append(f"     - Medium: {semgrep_counts.get('WARNING', 0)}")
                job.logs.append(f"     - Low: {semgrep_counts.get('INFO', 0)}")
            else:
                job.logs.append(
                    f"   • SAST (Semgrep): Not available (install with: pip install semgrep)"
                )

            # Claude AI findings
            job.logs.append(
                f"   • AI Scan 1 (Claude): {results.get('scan_1_issues', 'N/A')} issues"
            )
            job.logs.append(
                f"   • AI Scan 2 (Claude): {results.get('scan_2_issues', 'N/A')} issues"
            )
            job.logs.append(
                f"   • Merged AI Report: {results.get('total_issues_found', 0)} unique issues"
            )
            job.logs.append(
                f"   • High confidence (found by both AI scans): {results.get('issues_found_in_all_scans', 'N/A')}"
            )
            job.logs.append("=" * 60)

            # Store reports directory
            job.reports_dir = results["reports_dir"]
            job.report_path = results["reports_dir"].replace(str(script_dir) + "/", "")

            # Generate incident report
            job.logs.append("📝 Generating intelligent incident report...")
            try:
                from incident_report_generator_v2 import SmartIncidentReportGenerator

                report_dir = Path(results["reports_dir"])
                if report_dir.exists():
                    generator = SmartIncidentReportGenerator(str(report_dir))
                    incident_report_path = report_dir / "SECURITY_INCIDENT_REPORT.md"
                    generator.generate_incident_report(str(incident_report_path))
                    job.logs.append(
                        f"✓ Smart incident report generated: SECURITY_INCIDENT_REPORT.md"
                    )
            except Exception as e:
                job.logs.append(f"⚠ Could not generate incident report: {e}")

            save_jobs()

        else:
            # Handle failure
            error_msg = results.get("error", "Unknown error")
            job.status = "failed"
            job.error = error_msg
            job.logs.append(f"✗ Audit failed: {error_msg}")
            job.save_checkpoint()
            save_jobs()

    except BudgetExceededError as e:
        job.status = "failed"
        job.error = f"Budget exceeded: {str(e)}"
        job.logs.append(f"💰 ✗ Budget limit reached: {str(e)}")
        job.logs.append("   • Partial results may be available")
        job.logs.append("   • Consider increasing budget or using cost-optimized mode")
        job.save_checkpoint()
        save_jobs()

    except Exception as e:
        # Check if cancellation was the cause
        if "cancelled by user" in str(e).lower():
            job.status = "cancelled"
            job.current_stage = "Cancelled by user"
            job.logs.append("⚠️ Audit cancelled by user")
            job.save_checkpoint()
            save_jobs()
        else:
            job.status = "failed"
            job.error = str(e)
            job.logs.append(f"✗ Error: {e}")
            import traceback

            job.logs.append(traceback.format_exc())
            job.save_checkpoint()
            save_jobs()

    finally:
        job.end_time = datetime.now()
        save_jobs()


def _start_timeout_watchdog(job):
    """Start a watchdog thread that enforces audit timeout."""
    def watchdog():
        deadline = time.time() + AUDIT_TIMEOUT_SECONDS
        while time.time() < deadline:
            if job.status not in ("running", "queued"):
                return  # Job finished naturally
            time.sleep(30)
        # Timeout reached — mark job as timed out
        if job.status in ("running", "queued"):
            job.status = "failed"
            job.error = f"Audit timed out after {AUDIT_TIMEOUT_SECONDS // 3600}h {(AUDIT_TIMEOUT_SECONDS % 3600) // 60}m"
            job.end_time = datetime.now()
            job.logs.append(f"⏰ {job.error}")
            job.cancelled = True
            save_jobs()
    t = threading.Thread(target=watchdog, daemon=True)
    t.start()


def run_audit(job):
    """Run the audit in a separate thread"""
    try:
        job.status = "running"
        job.current_stage = "Starting audit..."
        save_jobs()  # Persist status change
        _start_timeout_watchdog(job)

        script_dir = Path(__file__).parent
        zip_path = Path(job.zip_path).resolve()

        job.logs.append(f"Starting audit for {job.client_name}")
        job.logs.append(f"Backup file: {zip_path}")
        job.progress = 5

        # Clean up any existing extraction directory
        extract_dir = script_dir / "client-sites" / job.client_name

        if extract_dir.exists():
            job.logs.append(f"⚠ Found existing directory: {extract_dir.name}")
            job.logs.append("🧹 Cleaning up old files...")
            try:
                shutil.rmtree(extract_dir)
                job.logs.append("✓ Old directory removed")
            except Exception as e:
                job.logs.append(f"⚠ Cleanup warning: {e}")
                # Try to continue anyway

        # Create fresh directory
        extract_dir.mkdir(parents=True, exist_ok=True)
        job.logs.append("✓ Created fresh extraction directory")

        # Extract using Python (more reliable on Windows)
        job.current_stage = "Extracting backup..."
        job.progress = 10

        job.logs.append("Starting extraction with Python zipfile...")
        if not extract_backup_python(zip_path, extract_dir, job):
            job.status = "failed"
            job.error = "Extraction failed"
            save_jobs()  # Persist status change
            return

        job.progress = 30
        job.current_stage = "Extraction complete!"

        # Find WordPress directory
        job.logs.append("Looking for WordPress files...")
        wp_paths = list(extract_dir.rglob("wp-config.php"))

        if not wp_paths:
            job.logs.append("⚠ wp-config.php not found, checking for wp-content...")
            wp_paths = list(extract_dir.rglob("wp-content"))

        if wp_paths:
            wp_dir = wp_paths[0].parent if wp_paths[0].is_file() else wp_paths[0].parent
            job.logs.append(f"✓ Found WordPress at: {wp_dir.relative_to(extract_dir)}")
            job.progress = 40
        else:
            job.logs.append("⚠ WordPress structure not found in standard location")
            wp_dir = extract_dir
            job.progress = 40

        # Store WordPress path for fix engine
        job.wordpress_path = str(wp_dir)

        # Use new reliable orchestrator if available, otherwise fall back to bash scripts
        if ORCHESTRATOR_AVAILABLE:
            job.logs.append("✓ Using triple-scan orchestrator:")
            job.logs.append("   • Scan 1: Claude Code CLI (deep semantic analysis)")
            job.logs.append("   • Scan 2: Claude Code CLI (reliability check)")
            job.logs.append("   • Scan 3: Google Gemini AI (different AI perspective)")
            job.logs.append("📊 Multi-model detection: Dual Claude + Gemini AI")
            run_audit_with_orchestrator(job, wp_dir, script_dir)
            return

        # Fallback: Check for audit script
        audit_script = script_dir / "auto-audit.sh"

        if not audit_script.exists():
            job.logs.append(f"⚠ Audit script not found at: {audit_script}")
            job.logs.append("✓ Extraction completed successfully!")
            job.logs.append(f"✓ Files extracted to: {extract_dir}")
            job.logs.append(f"✓ WordPress location: {wp_dir}")
            job.status = "completed"
            job.progress = 100
            job.current_stage = "Extraction complete (no audit script)"
            save_jobs()  # Persist status change
            return

        # Run audit script with Git Bash (legacy fallback)
        job.current_stage = "Running security audit..."
        job.logs.append("Starting security audit with bash script (legacy mode)...")

        git_bash_paths = [
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files (x86)\Git\bin\bash.exe",
            os.path.expanduser(r"~\AppData\Local\Programs\Git\bin\bash.exe"),
        ]

        bash_exe = "bash"
        for path in git_bash_paths:
            if os.path.exists(path):
                bash_exe = path
                job.logs.append(f"✓ Found Git Bash at: {path}")
                break

        cmd = [bash_exe, str(audit_script), str(zip_path)]

        # Ensure PATH includes claude location
        env = os.environ.copy()
        claude_path = os.path.expanduser("~/.local/bin")
        if claude_path not in env.get("PATH", ""):
            env["PATH"] = f"{claude_path}{os.pathsep}{env.get('PATH', '')}"

        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            universal_newlines=True,
            encoding="utf-8",
            errors="replace",  # Replace problematic characters instead of crashing
            bufsize=1,
            env=env,
        )

        # Store process handle for cancellation
        job.process = process

        stage_map = {
            "Setting up directories": 10,
            "Extracting backup": 20,
            "Auto-detecting WordPress": 30,
            "Discovery Agent": 40,
            "SQL Injection": 50,
            "XSS Scanner": 60,
            "Auth Auditor": 70,
            "File Security": 80,
            "Additional Checks": 90,
        }

        for line in iter(process.stdout.readline, ""):
            # Check if job was cancelled
            if job.cancelled:
                job.logs.append("⚠️ Cancelling audit...")
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                job.status = "cancelled"
                job.current_stage = "Cancelled by user"
                job.logs.append("✗ Audit cancelled")
                # Save checkpoint so user can resume if desired
                job.save_checkpoint()
                save_jobs()  # Persist status change
                return

            line = line.strip()
            if line:
                job.logs.append(line)

                for stage, progress in stage_map.items():
                    if stage.lower() in line.lower():
                        job.progress = progress
                        job.current_stage = stage
                        # Save checkpoint after each stage
                        job.save_checkpoint()
                        break

                if "AUDIT COMPLETE" in line or "Reports:" in line:
                    job.progress = 100
                    job.current_stage = "Complete"

                if "Reports:" in line or "security-audit-reports" in line:
                    match = re.search(r"security-audit-reports/([^\s]+)", line)
                    if match:
                        job.report_path = match.group(0)

        process.wait()

        if process.returncode == 0:
            job.status = "completed"
            job.progress = 100
            job.current_stage = "Audit completed successfully"
            job.logs.append("✓ Audit completed successfully!")

            # Generate smart incident report
            if job.report_path:
                job.logs.append("📝 Generating intelligent incident report...")
                try:
                    from incident_report_generator_v2 import (
                        SmartIncidentReportGenerator,
                    )

                    report_dir = script_dir / job.report_path
                    if report_dir.exists():
                        generator = SmartIncidentReportGenerator(str(report_dir))
                        incident_report_path = (
                            report_dir / "SECURITY_INCIDENT_REPORT.md"
                        )
                        generator.generate_incident_report(str(incident_report_path))
                        job.logs.append(
                            f"✓ Smart incident report generated: SECURITY_INCIDENT_REPORT.md"
                        )
                        job.logs.append("📊 Intelligent analysis includes:")
                        job.logs.append(
                            "   - Attack entry point (HIGH confidence determination)"
                        )
                        job.logs.append("   - Why security defenses failed")
                        job.logs.append("   - Root cause analysis with evidence")
                        job.logs.append("   - Context-aware prevention recommendations")
                        job.logs.append(
                            "   - Implementation timeline with cost estimates"
                        )
                except Exception as e:
                    job.logs.append(f"⚠ Could not generate incident report: {e}")
                    import traceback

                    job.logs.append(f"   Error details: {traceback.format_exc()}")

            save_jobs()  # Persist status change
        else:
            job.status = "failed"
            job.error = f"Audit failed with exit code {process.returncode}"
            job.logs.append(f"✗ {job.error}")
            # Save checkpoint so user can resume from where it failed
            job.save_checkpoint()
            save_jobs()  # Persist status change

    except Exception as e:
        job.status = "failed"
        job.error = str(e)
        job.logs.append(f"✗ Error: {e}")
        # Save checkpoint so user can resume
        job.save_checkpoint()
        save_jobs()  # Persist status change

    finally:
        job.end_time = datetime.now()


class AuditRequestHandler(http.server.SimpleHTTPRequestHandler):
    def _safe_wfile_write(self, data):
        """
        Safe wrapper around wfile.write() that handles connection errors.

        Prevents crashes from:
        - ConnectionAbortedError (client disconnects during response)
        - BrokenPipeError (client closes socket)
        - ConnectionResetError (network issues)
        """
        try:
            return self.wfile._original_write(data)
        except (ConnectionAbortedError, BrokenPipeError, ConnectionResetError):
            # Client disconnected - silently ignore
            # This is normal behavior when browsers cancel requests or close tabs
            pass
        except Exception as e:
            # Log unexpected errors but don't crash the server
            print(f"⚠️  Unexpected write error: {type(e).__name__}: {e}")
            pass

    def _check_auth(self):
        """Check if the request has valid authentication.
        Returns True if authenticated, False otherwise."""
        if TEST_MODE:
            return True
        if AUTH_TOKEN is None:
            return True  # Auth not configured

        # Check X-API-Key header
        api_key = self.headers.get('X-API-Key', '')
        if api_key and hmac.compare_digest(api_key, AUTH_TOKEN):
            return True

        return False

    def _send_auth_required(self):
        """Send a 401 response for unauthenticated API requests."""
        self.send_response(401)
        self.send_header('Content-type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({
            'error': 'Authentication required',
            'code': 'AUTH_REQUIRED'
        }).encode())

    def end_headers(self):
        """Add security headers to all responses."""
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('X-XSS-Protection', '1; mode=block')
        self.send_header('Referrer-Policy', 'strict-origin-when-cross-origin')
        self.send_header('Content-Security-Policy',
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self'")
        super().end_headers()

    def setup(self):
        """Override setup to wrap wfile.write with safety"""
        super().setup()
        # Store original write method
        self.wfile._original_write = self.wfile.write
        # Replace with our safe version
        self.wfile.write = lambda data: self._safe_wfile_write(data)

    def do_GET(self):
        global audit_jobs, Path

        # Request logging (only in debug mode)
        if DEBUG_MODE:
            with open("all-requests.log", "a") as logf:
                logf.write(f"REQUEST: {self.path}\n")

        # === Health check endpoint (no auth required) ===
        if self.path == '/api/health':
            self.send_response(200)
            self.send_header("Content-type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')
            return

        # === Authentication check for API endpoints ===
        if self.path.startswith('/api/') and not self.path.startswith('/api/auth/'):
            if not self._check_auth():
                self._send_auth_required()
                return

        if self.path == "/favicon.ico":
            # Serve inline SVG favicon (shield icon)
            svg = (
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
                '<path d="M32 4L8 16v16c0 14.4 10.2 27.8 24 32 '
                '13.8-4.2 24-17.6 24-32V16L32 4z" fill="#3b82f6"/>'
                '<path d="M28 34l-6-6 3-3 3 3 9-9 3 3-12 12z" fill="#fff"/>'
                '</svg>'
            )
            data = svg.encode()
            self.send_response(200)
            self.send_header("Content-type", "image/svg+xml")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
            self.wfile.write(data)

        elif self.path == "/" or self.path == "/index.html":
            self.send_response(200)
            self.send_header("Content-type", "text/html")
            self.end_headers()
            self.wfile.write(get_html_page().encode())

        elif self.path.startswith("/fix.html"):
            # Serve fix.html from static folder
            try:
                with open("static/fix.html", "rb") as f:
                    content = f.read()
                self.send_response(200)
                self.send_header("Content-type", "text/html")
                self.send_header("Content-length", len(content))
                self.end_headers()
                self.wfile.write(content)
            except Exception as e:
                self.send_error(500, f"Error serving fix.html: {str(e)}")

        elif self.path == "/api/jobs":
            self.send_response(200)
            self.send_header("Content-type", "application/json")
            self.end_headers()
            jobs = [job.to_dict() for job in audit_jobs.values()]
            self.wfile.write(json.dumps(jobs).encode())

        elif self.path == "/api/config/claude":
            try:
                with open("config.json", "r") as f:
                    config = json.load(f)

                response_data = {
                    "claude_mode": config.get("claude_mode", "cli"),
                    "has_api_key": bool(config.get("anthropic_api_key", "").strip()),
                }

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(response_data).encode())
            except Exception as e:
                self.send_error(500, f"Failed to read config: {str(e)}")
            return

        elif self.path.startswith("/api/status/"):
            job_id = self.path.split("/")[-1]
            if job_id in audit_jobs:
                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(audit_jobs[job_id].to_dict()).encode())
            else:
                self.send_error(404, "Job not found")

        elif self.path.startswith("/api/delete-job/"):
            job_id = self.path.split("/")[-1]
            if job_id in audit_jobs:
                job = audit_jobs[job_id]
                cleaned = []
                # Clean up associated files and directories
                for attr, label in [
                    ("wordpress_path", "WordPress files"),
                    ("reports_dir", "Reports"),
                ]:
                    dir_path = getattr(job, attr, None)
                    if dir_path and os.path.isdir(dir_path):
                        try:
                            shutil.rmtree(dir_path)
                            cleaned.append(label)
                        except Exception:
                            pass
                # Clean checkpoint files
                checkpoint_dir = os.path.join("checkpoints", job_id)
                if os.path.isdir(checkpoint_dir):
                    try:
                        shutil.rmtree(checkpoint_dir)
                        cleaned.append("Checkpoints")
                    except Exception:
                        pass
                # Clean uploaded zip
                zip_path = getattr(job, "zip_path", None)
                if zip_path and os.path.isfile(zip_path):
                    try:
                        os.remove(zip_path)
                        cleaned.append("Upload")
                    except Exception:
                        pass

                del audit_jobs[job_id]
                save_jobs()  # Persist deletion
                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({
                    "message": "Job deleted",
                    "cleaned": cleaned,
                }).encode())
            else:
                self.send_error(404, "Job not found")

        elif self.path == "/api/clear-jobs":
            # Clear completed and failed jobs
            jobs_to_remove = [
                k
                for k, v in audit_jobs.items()
                if v.status not in ["running", "queued"]
            ]
            for jid in jobs_to_remove:
                job = audit_jobs[jid]
                # Clean up associated files
                for attr in ("wordpress_path", "reports_dir"):
                    dir_path = getattr(job, attr, None)
                    if dir_path and os.path.isdir(dir_path):
                        try:
                            shutil.rmtree(dir_path)
                        except Exception:
                            pass
                checkpoint_dir = os.path.join("checkpoints", jid)
                if os.path.isdir(checkpoint_dir):
                    try:
                        shutil.rmtree(checkpoint_dir)
                    except Exception:
                        pass
                zip_path = getattr(job, "zip_path", None)
                if zip_path and os.path.isfile(zip_path):
                    try:
                        os.remove(zip_path)
                    except Exception:
                        pass
                del audit_jobs[jid]
            save_jobs()  # Persist clear operation
            self.send_response(200)
            self.send_header("Content-type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({
                "message": f"{len(jobs_to_remove)} jobs cleared",
                "cleared_count": len(jobs_to_remove),
            }).encode())

        elif self.path.startswith("/api/job/") and "/backups" in self.path:
            # Get available backups for a job
            job_id = self.path.split("/")[3]

            if job_id not in audit_jobs:
                self.send_error(404, "Job not found")
                return

            job = audit_jobs[job_id]

            # Get all backups for this job from fix history
            backups = []
            if job.fix_history:
                for idx, session in enumerate(job.fix_history):
                    backup_path = session.get("backup_path")
                    if backup_path and os.path.exists(backup_path):
                        backups.append(
                            {
                                "name": os.path.basename(backup_path),
                                "path": backup_path,
                                "size_mb": session.get("backup_size_mb"),
                                "timestamp": session.get("timestamp"),
                                "total_issues": session.get("total"),
                                "applied": session.get("applied"),
                                "failed": session.get("failed"),
                                "skipped": session.get("skipped"),
                                "download_url": f"/download/backup/{os.path.basename(backup_path)}",
                            }
                        )

            self.send_response(200)
            self.send_header("Content-type", "application/json")
            self.end_headers()
            self.wfile.write(
                json.dumps({"backups": backups, "has_fixes": len(backups) > 0}).encode()
            )

        elif self.path.startswith("/download/backup/"):
            # Serve backup file for download
            backup_filename = self.path.split("/")[-1]
            backup_path = os.path.join("backups", backup_filename)

            if not os.path.exists(backup_path):
                self.send_error(404, "Backup file not found")
                return

            try:
                with open(backup_path, "rb") as f:
                    backup_data = f.read()

                self.send_response(200)
                self.send_header("Content-type", "application/zip")
                self.send_header(
                    "Content-Disposition", f'attachment; filename="{backup_filename}"'
                )
                self.send_header("Content-length", len(backup_data))
                self.end_headers()
                self.wfile.write(backup_data)
            except Exception as e:
                self.send_error(500, f"Error downloading backup: {str(e)}")

        elif self.path.startswith("/api/reports/") and "/download/" in self.path:
            # Serve standalone HTML file for download
            # Path format: /api/reports/{job_id}/download/{filename}
            parts = self.path.split("/")
            if len(parts) >= 6:
                job_id = parts[3]
                filename = parts[5]

                # Try to find the report directory - handle both short job IDs and full directory names
                reports_dir = None

                # First check if job exists in memory
                if job_id in audit_jobs:
                    job = audit_jobs[job_id]
                    if job.reports_dir:
                        reports_dir = job.reports_dir

                # If not found, try to match by pattern in security-audit-reports directory
                if not reports_dir:
                    # Extract client name from job_id (e.g., "bolteglasscomau-110325" from "bolteglasscomau-110325-80")
                    client_pattern = (
                        "-".join(job_id.split("-")[:-1]) if "-" in job_id else job_id
                    )

                    # Look for matching directories
                    reports_base = Path("security-audit-reports")
                    if reports_base.exists():
                        # Find directories that start with the client pattern
                        matching_dirs = list(reports_base.glob(f"{client_pattern}*"))

                        # Sort by modification time to get the most recent
                        matching_dirs.sort(
                            key=lambda x: x.stat().st_mtime, reverse=True
                        )

                        if matching_dirs:
                            reports_dir = str(matching_dirs[0])

                if not reports_dir:
                    self.send_error(404, "Report directory not found")
                    return

                file_path = os.path.join(reports_dir, filename)

                if not os.path.exists(file_path):
                    self.send_error(404, "File not found")
                    return

                # Read and serve the HTML file
                with open(file_path, "r", encoding="utf-8") as f:
                    html_content = f.read()

                self.send_response(200)
                self.send_header("Content-type", "text/html")
                self.send_header(
                    "Content-Disposition", f'attachment; filename="{filename}"'
                )
                self.end_headers()
                self.wfile.write(html_content.encode("utf-8"))
            else:
                self.send_error(400, "Invalid path")
                return

        elif self.path.startswith("/download/package/"):
            # Serve modified files package for download
            package_filename = self.path.split("/")[-1]
            package_path = os.path.join("backups", package_filename)

            if not os.path.exists(package_path):
                self.send_error(404, "Package file not found")
                return

            try:
                with open(package_path, "rb") as f:
                    package_data = f.read()

                self.send_response(200)
                self.send_header("Content-type", "application/zip")
                self.send_header(
                    "Content-Disposition", f'attachment; filename="{package_filename}"'
                )
                self.send_header("Content-length", len(package_data))
                self.end_headers()
                self.wfile.write(package_data)
            except Exception as e:
                self.send_error(500, f"Error downloading package: {str(e)}")

        # Export reports as PDF/HTML
        elif self.path.startswith("/api/reports/") and "/export" in self.path:
            job_id = self.path.split("/")[3]

            if job_id not in audit_jobs:
                self.send_error(404, "Job not found")
                return

            job = audit_jobs[job_id]

            try:
                from pdf_exporter import generate_pdf_report

                # Generate HTML report
                html_file = generate_pdf_report(job.reports_dir, job.client_name)

                # Read HTML content
                with open(html_file, "r", encoding="utf-8") as f:
                    html_content = f.read()

                # Return HTML for browser to print/save as PDF
                self.send_response(200)
                self.send_header("Content-type", "text/html")
                self.send_header(
                    "Content-Disposition",
                    f'inline; filename="{job.client_name}-report.html"',
                )
                self.end_headers()
                self.wfile.write(html_content.encode("utf-8"))

            except Exception as e:
                self.send_error(500, f"Error generating report: {str(e)}")

        # Get parsed reports for a specific job
        elif self.path.startswith("/api/reports/") and "/incident" in self.path:
            # Serve incident report
            job_id = self.path.split("/")[3]

            if job_id not in audit_jobs:
                self.send_error(404, "Job not found")
                return

            job = audit_jobs[job_id]

            # Find incident report
            reports_dir = job.reports_dir
            if not reports_dir or not os.path.exists(reports_dir):
                reports_base = Path("security-audit-reports")
                if reports_base.exists():
                    matching_dirs = sorted(
                        [
                            d
                            for d in reports_base.iterdir()
                            if d.is_dir() and d.name.startswith(job.client_name)
                        ],
                        key=lambda x: x.stat().st_mtime,
                        reverse=True,
                    )
                    if matching_dirs:
                        reports_dir = str(matching_dirs[0])

            incident_report_path = Path(reports_dir) / "SECURITY_INCIDENT_REPORT.md"

            if not incident_report_path.exists():
                self.send_error(404, "Incident report not found")
                return

            # Serve as markdown file
            self.send_response(200)
            self.send_header("Content-type", "text/markdown; charset=utf-8")
            self.send_header(
                "Content-Disposition",
                f'inline; filename="incident_report_{job.client_name}.md"',
            )
            self.end_headers()

            with open(incident_report_path, "rb") as f:
                self.wfile.write(f.read())

        elif self.path.startswith("/api/reports/") and self.path.endswith("/fix-prompt"):
            job_id = self.path.split("/")[3]

            if job_id not in audit_jobs:
                self.send_error(404, "Job not found")
                return

            job = audit_jobs[job_id]

            try:
                # Resolve reports_dir using same pattern as /parsed endpoint
                reports_dir = job.reports_dir

                if not reports_dir or not os.path.exists(reports_dir):
                    reports_base = Path("security-audit-reports")
                    if reports_base.exists():
                        matching_dirs = sorted(
                            [
                                d
                                for d in reports_base.iterdir()
                                if d.is_dir() and d.name.startswith(job.client_name)
                            ],
                            key=lambda x: x.stat().st_mtime,
                            reverse=True,
                        )
                        if matching_dirs:
                            reports_dir = str(matching_dirs[0])
                            job.reports_dir = reports_dir
                            save_jobs()

                if not reports_dir or not os.path.exists(reports_dir):
                    self.send_error(404, f"No reports found for {job.client_name}")
                    return

                prompt_text = None
                issue_count = 0

                # Fast path: return saved file if it already exists
                saved_prompt = Path(reports_dir) / "fix-agent-prompt.md"
                if saved_prompt.exists():
                    prompt_text = saved_prompt.read_text(encoding="utf-8")
                else:
                    # Generate on-the-fly from report data
                    triaged_path = Path(reports_dir) / "security-report-triaged.json"
                    report_path = Path(reports_dir) / "security-report.json"
                    load_path = triaged_path if triaged_path.exists() else report_path

                    if not load_path.exists():
                        self.send_error(404, "No report file found")
                        return

                    with open(load_path, "r", encoding="utf-8") as f:
                        report_data = json.load(f)

                    issues = report_data.get("verified_findings") or report_data.get("issues", [])
                    issue_count = len(issues)

                    from fix_prompt_generator import FixPromptGenerator
                    prompt_text = FixPromptGenerator().generate(
                        report_data,
                        client_name=job.client_name,
                        output_path=saved_prompt,  # save so next call uses fast path
                    )

                response_body = json.dumps({
                    "prompt": prompt_text,
                    "issue_count": issue_count,
                    "client_name": job.client_name,
                    "generated_at": datetime.now().isoformat(),
                }).encode("utf-8")

                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(response_body)))
                self.end_headers()
                self.wfile.write(response_body)

            except Exception as e:
                import traceback
                print(f"Error generating fix prompt: {e}\n{traceback.format_exc()}")
                error_body = json.dumps({"error": "Failed to generate fix prompt"}).encode("utf-8")
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(error_body)))
                self.end_headers()
                self.wfile.write(error_body)
            return

        elif self.path.startswith("/api/reports/") and "/parsed" in self.path:
            if DEBUG_MODE:
                with open("endpoint-hit.log", "a") as logf:
                    logf.write(f"ENDPOINT HIT: {self.path}\n")

            job_id = self.path.split("/")[3]

            if job_id not in audit_jobs:
                self.send_error(404, "Job not found")
                return

            job = audit_jobs[job_id]

            # Parse reports - try new JSON format first, then fallback to old format
            try:
                # If reports_dir is not set, try to find it
                reports_dir = job.reports_dir

                if not reports_dir or not os.path.exists(reports_dir):
                    # Search for most recent report directory matching client name
                    reports_base = Path("security-audit-reports")
                    if reports_base.exists():
                        matching_dirs = sorted(
                            [
                                d
                                for d in reports_base.iterdir()
                                if d.is_dir() and d.name.startswith(job.client_name)
                            ],
                            key=lambda x: x.stat().st_mtime,
                            reverse=True,
                        )
                        if matching_dirs:
                            reports_dir = str(matching_dirs[0])
                            # Update job with found directory
                            job.reports_dir = reports_dir
                            save_jobs()

                if not reports_dir or not os.path.exists(reports_dir):
                    self.send_error(404, f"No reports found for {job.client_name}")
                    return

                # Try triaged report first (has verified/uncertain/false positive classifications)
                triaged_report_path = Path(reports_dir) / "security-report-triaged.json"
                security_report_path = Path(reports_dir) / "security-report.json"

                # Prefer triaged report if it exists, otherwise use security report
                report_to_load = (
                    triaged_report_path
                    if triaged_report_path.exists()
                    else security_report_path
                )

                if report_to_load.exists():
                    with open(report_to_load, "r") as f:
                        security_data = json.load(f)

                    # Convert to frontend format
                    # Try triaged report format first - ONLY show verified findings
                    # (uncertain and false_positives are filtered out by triage)
                    issues = security_data.get("verified_findings", [])

                    # Fallback to old format if no triaged findings
                    if not issues:
                        issues = security_data.get("issues", [])

                    # HOTFIX: Fix duplicate IDs for all reports
                    # This ensures WPScan buttons work correctly
                    from collections import Counter

                    id_counts = Counter(issue.get("id") for issue in issues)
                    duplicates = {
                        id: count for id, count in id_counts.items() if count > 1
                    }

                    if duplicates:
                        print(
                            f"🔧 HOTFIX: Found {len(duplicates)} duplicate IDs in job {job_id}: {list(duplicates.keys())}"
                        )
                        # Auto-fix duplicate IDs
                        occurrence_tracker = {}
                        # Sort by file path for deterministic ordering
                        issues.sort(key=lambda i: (i.get("file", ""), i.get("line", 0)))

                        for issue in issues:
                            issue_id = issue.get("id")
                            if issue_id in duplicates:
                                occurrence = occurrence_tracker.get(issue_id, 0)
                                occurrence_tracker[issue_id] = occurrence + 1

                                # Add suffix to duplicates (keep first occurrence unchanged)
                                if occurrence > 0:
                                    new_id = f"{issue_id}-dup{occurrence}"
                                    issue["id"] = new_id
                                    issue["original_id"] = issue_id

                        if DEBUG_MODE:
                            print(f"HOTFIX: Fixed {sum(duplicates.values()) - len(duplicates)} duplicate IDs")

                    # HOTFIX: Also fix duplicate IDs in component structures
                    # The component structures are loaded from JSON and contain nested issue arrays
                    # that also need deduplication to match the fixed issues array
                    # NOTE: This runs even if no duplicates were found in THIS load, because the JSON
                    # file might have stale component structures from before deduplication
                    components = security_data.get("components", {})
                    if components:
                        fixed_count = 0

                        # Sync ALL component issue IDs with the main deduplicated issues array
                        # Match by file path + line number to ensure accuracy
                        for category in ["malware", "vulnerable", "low_risk"]:
                            if category in components:
                                for component in components[category]:
                                    component_issues = component.get("issues", [])
                                    for comp_issue in component_issues:
                                        comp_file = comp_issue.get("file", "")
                                        comp_line = comp_issue.get("line")

                                        # Find the matching issue in the deduplicated issues array
                                        matching_issue = next(
                                            (
                                                i
                                                for i in issues
                                                if i.get("file") == comp_file
                                                and i.get("line") == comp_line
                                            ),
                                            None,
                                        )

                                        if matching_issue:
                                            old_id = comp_issue.get("id")
                                            new_id = matching_issue["id"]

                                            if old_id != new_id:
                                                comp_issue["id"] = new_id
                                                if "original_id" in matching_issue:
                                                    comp_issue["original_id"] = (
                                                        matching_issue["original_id"]
                                                    )
                                                fixed_count += 1
                                                print(
                                                    f"   Component '{component.get('name', 'unknown')}': {old_id} → {new_id} ({comp_file[:40]})"
                                                )

                        if fixed_count > 0:
                            print(
                                f"✅ HOTFIX: Fixed {fixed_count} duplicate IDs in component structures"
                            )

                    # Map auto_fix_classification to auto_fixable boolean for frontend
                    for issue in issues:
                        classification = issue.get("auto_fix_classification", "")
                        issue["auto_fixable"] = classification == "AUTO_FIX_SAFE"

                    # Calculate stats by severity
                    stats_by_severity = {
                        "critical": 0,
                        "high": 0,
                        "medium": 0,
                        "low": 0,
                    }
                    stats_by_type = {}

                    for issue in issues:
                        severity = issue.get("severity", "low").lower()
                        if severity in stats_by_severity:
                            stats_by_severity[severity] += 1

                        issue_type = issue.get("type", "unknown")
                        stats_by_type[issue_type] = stats_by_type.get(issue_type, 0) + 1

                    # Group issues by component (plugin/theme/core)
                    import re
                    from collections import defaultdict

                    components = defaultdict(list)
                    for issue in issues:
                        file_path = issue.get("file", "")

                        # Extract component
                        if "wp-content/plugins/" in file_path:
                            match = re.search(r"wp-content/plugins/([^/]+)", file_path)
                            comp_name = match.group(1) if match else "unknown"
                            comp_type = "plugin"
                        elif "wp-content/themes/" in file_path:
                            match = re.search(r"wp-content/themes/([^/]+)", file_path)
                            comp_name = match.group(1) if match else "unknown"
                            comp_type = "theme"
                        elif "wp-config" in file_path:
                            comp_name = "wp-config.php"
                            comp_type = "core"
                        elif ".htaccess" in file_path:
                            comp_name = ".htaccess"
                            comp_type = "core"
                        elif file_path.endswith(".php") or file_path.endswith(".sql"):
                            comp_name = file_path
                            comp_type = "suspicious_file"
                        else:
                            comp_name = file_path or "other"
                            comp_type = "other"

                        components[f"{comp_type}:{comp_name}"].append(issue)

                    # Create component summary
                    component_groups = []
                    for comp_key, comp_issues in sorted(
                        components.items(), key=lambda x: len(x[1]), reverse=True
                    ):
                        comp_type, comp_name = comp_key.split(":", 1)
                        comp_severities = {
                            "critical": 0,
                            "high": 0,
                            "medium": 0,
                            "low": 0,
                        }
                        auto_fix_count = 0

                        for issue in comp_issues:
                            sev = issue.get("severity", "low").lower()
                            if sev in comp_severities:
                                comp_severities[sev] += 1
                            # Check auto_fix_classification field
                            if issue.get(
                                "auto_fix_classification"
                            ) == "AUTO_FIX_SAFE" or issue.get("auto_fixable"):
                                auto_fix_count += 1

                        component_groups.append(
                            {
                                "type": comp_type,
                                "name": comp_name,
                                "issue_count": len(comp_issues),
                                "auto_fixable": auto_fix_count,
                                "severities": comp_severities,
                                "issues": comp_issues,
                            }
                        )

                    # Get triage counts from summary (set by triage phase)
                    summary = security_data.get("summary", {})
                    auto_fixable = summary.get("auto_fix_safe", 0)
                    manual_review = summary.get("manual_review", 0)

                    total_issues = len(issues)
                    critical_count = stats_by_severity["critical"]

                    # Calculate component counts by HIGHEST severity (for dashboard cards)
                    # Categorize each component by its most severe issue
                    component_counts_by_severity = {
                        "critical": 0,
                        "high": 0,
                        "medium": 0,
                        "low": 0,
                    }

                    components_dict = security_data.get("components", {})

                    # Process all non-malware components
                    for category in ["vulnerable", "low_risk"]:
                        for component in components_dict.get(category, []):
                            severity_breakdown = component.get("severity_breakdown", {})

                            # Categorize by highest severity in component
                            if severity_breakdown.get("CRITICAL", 0) > 0:
                                component_counts_by_severity["critical"] += 1
                            elif severity_breakdown.get("HIGH", 0) > 0:
                                component_counts_by_severity["high"] += 1
                            elif severity_breakdown.get("MEDIUM", 0) > 0:
                                component_counts_by_severity["medium"] += 1
                            elif severity_breakdown.get("LOW", 0) > 0:
                                component_counts_by_severity["low"] += 1



                    parsed_data = {
                        "summary": {
                            "alert_level": "critical"
                            if critical_count > 0
                            else "medium"
                            if total_issues > 0
                            else "low",
                            "alert_message": f"Found {critical_count} critical issues"
                            if critical_count > 0
                            else f"Found {total_issues} issues",
                            "total_issues": total_issues,
                            "critical_issues": critical_count,
                            "high_issues": stats_by_severity["high"],
                            "reports_count": 1,
                            "client_name": security_data.get(
                                "client_name", job.client_name
                            ),
                            # FIX: Use component_summary values which correctly include isolated_malware
                            # The triaged report stores correct values in summary.component_summary
                            # Check component_summary first, then fall back to summary (for non-triaged reports)
                            "malware_components": summary.get("component_summary", {}).get(
                                "malware_components", summary.get("malware_components", 0)
                            ),
                            "vulnerable_components": summary.get("component_summary", {}).get(
                                "vulnerable_components", summary.get("vulnerable_components", 0)
                            ),
                            "low_risk_components": summary.get("component_summary", {}).get(
                                "low_risk_components", summary.get("low_risk_components", 0)
                            ),
                            "isolated_malware": summary.get("component_summary", {}).get(
                                "isolated_malware", summary.get("isolated_malware", 0)
                            ),
                            # NEW: Component counts by highest severity (for dashboard cards)
                            "critical_components": component_counts_by_severity[
                                "critical"
                            ],
                            "high_components": component_counts_by_severity["high"],
                            "medium_components": component_counts_by_severity["medium"],
                            "low_components": component_counts_by_severity["low"],
                        },
                        "reports": [],  # Not used in new format
                        "issues": issues,
                        "component_groups": component_groups,  # OLD: Legacy format (backwards compatibility)
                        "components": security_data.get(
                            "components", {}
                        ),  # NEW: Component grouping from component_grouper.py
                        "isolated_issues": security_data.get(
                            "isolated_issues", []
                        ),  # NEW: Isolated issues
                        # TRANSPARENCY FIX: Include false positives for user visibility
                        "false_positives": security_data.get(
                            "false_positives", []
                        ),  # Dismissed findings with full details
                        "false_positives_count": security_data.get(
                            "false_positives_count", 0
                        ),  # Count of dismissed findings
                        "stats": {
                            "total_issues": total_issues,
                            "by_severity": stats_by_severity,
                            "by_type": stats_by_type,
                            "auto_fixable": auto_fixable,
                            "manual_review": manual_review,
                            "api_cost": job.api_cost,  # Scan cost in USD
                            **stats_by_severity,  # Flatten for easy access
                        },
                    }
                else:
                    # Fallback to old bash script format
                    from report_parser import ReportParser

                    parser = ReportParser(reports_dir)
                    parsed_data = parser.parse_all_reports()

                    # Add component counts from the security report
                    import json as json_lib

                    triaged_report = Path(reports_dir) / "security-report-triaged.json"
                    if triaged_report.exists():
                        with open(triaged_report) as f:
                            report_data = json_lib.load(f)
                            summary = report_data.get("summary", {})

                            # FIX: Use component_summary values which correctly include isolated_malware
                            # The triaged report stores correct values in summary.component_summary
                            # Check component_summary first, then fall back to summary (for non-triaged reports)
                            comp_summary = summary.get("component_summary", {})
                            parsed_data["summary"]["malware_components"] = comp_summary.get(
                                "malware_components", summary.get("malware_components", 0)
                            )
                            parsed_data["summary"]["vulnerable_components"] = comp_summary.get(
                                "vulnerable_components", summary.get("vulnerable_components", 0)
                            )
                            parsed_data["summary"]["low_risk_components"] = comp_summary.get(
                                "low_risk_components", summary.get("low_risk_components", 0)
                            )
                            parsed_data["summary"]["isolated_malware"] = comp_summary.get(
                                "isolated_malware", summary.get("isolated_malware", 0)
                            )

                            # Calculate severity-based component counts from components dict
                            components_dict = report_data.get("components", {})
                            component_counts_by_severity = {
                                "critical": 0,
                                "high": 0,
                                "medium": 0,
                                "low": 0,
                            }

                            # Process all non-malware components
                            for category in ["vulnerable", "low_risk"]:
                                for component in components_dict.get(category, []):
                                    severity_breakdown = component.get(
                                        "severity_breakdown", {}
                                    )

                                    # Categorize by highest severity in component
                                    if severity_breakdown.get("CRITICAL", 0) > 0:
                                        component_counts_by_severity["critical"] += 1
                                    elif severity_breakdown.get("HIGH", 0) > 0:
                                        component_counts_by_severity["high"] += 1
                                    elif severity_breakdown.get("MEDIUM", 0) > 0:
                                        component_counts_by_severity["medium"] += 1
                                    elif severity_breakdown.get("LOW", 0) > 0:
                                        component_counts_by_severity["low"] += 1

                            # Add severity-based component counts to summary
                            parsed_data["summary"]["critical_components"] = (
                                component_counts_by_severity["critical"]
                            )
                            parsed_data["summary"]["high_components"] = (
                                component_counts_by_severity["high"]
                            )
                            parsed_data["summary"]["medium_components"] = (
                                component_counts_by_severity["medium"]
                            )
                            parsed_data["summary"]["low_components"] = (
                                component_counts_by_severity["low"]
                            )

                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(parsed_data).encode())
            except Exception as e:
                import traceback
                if DEBUG_MODE:
                    print(f"Error parsing reports for {job_id}: {traceback.format_exc()}")
                self.send_error(500, f"Error parsing reports: {str(e)}")

        # Serve static files
        elif self.path.startswith("/static/"):
            try:
                # Remove /static/ prefix and get file path
                file_path = self.path[8:]  # Remove '/static/'
                # Remove query string if present
                if "?" in file_path:
                    file_path = file_path.split("?")[0]

                static_file = Path("static") / file_path

                if not static_file.exists() or not static_file.is_file():
                    self.send_error(404, "File not found")
                    return

                # Determine content type
                content_types = {
                    ".html": "text/html",
                    ".css": "text/css",
                    ".js": "application/javascript",
                    ".json": "application/json",
                    ".png": "image/png",
                    ".jpg": "image/jpeg",
                    ".gif": "image/gif",
                    ".svg": "image/svg+xml",
                }
                content_type = content_types.get(static_file.suffix, "text/plain")

                # Read and send file
                with open(static_file, "rb") as f:
                    content = f.read()

                self.send_response(200)
                self.send_header("Content-type", content_type)
                self.send_header("Content-length", len(content))
                self.end_headers()
                self.wfile.write(content)

            except Exception as e:
                if DEBUG_MODE:
                    import traceback
                    print(f"Static file error ({self.path}): {traceback.format_exc()}")
                self.send_error(500, f"Error serving static file: {str(e)}")

        else:
            self.send_error(404, "Not found")

    def do_POST(self):
        global audit_jobs, job_id_counter

        # === Auth verify endpoint (no auth required) ===
        if self.path == "/api/auth/verify":
            try:
                content_length = int(self.headers.get('Content-Length', 0))
                body = self.rfile.read(content_length)
                data = json.loads(body)
                token = data.get('token', '')
                if AUTH_TOKEN and hmac.compare_digest(token, AUTH_TOKEN):
                    self.send_response(200)
                    self.send_header('Content-type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps({'authenticated': True}).encode())
                else:
                    self.send_response(401)
                    self.send_header('Content-type', 'application/json')
                    self.end_headers()
                    self.wfile.write(json.dumps({'authenticated': False, 'error': 'Invalid token'}).encode())
            except Exception:
                self.send_error(400, 'Invalid request body')
            return

        # === Authentication check for API endpoints ===
        if self.path.startswith('/api/') and not self.path.startswith('/api/auth/'):
            if not self._check_auth():
                self._send_auth_required()
                return

        # === CSRF protection: verify Origin header ===
        origin = self.headers.get('Origin', '')
        if origin and not TEST_MODE:
            # Allow requests from our own server (internal port and external/Docker port)
            external_port = os.environ.get("WP_AUDIT_PORT", "")
            allowed_origins = [
                f'http://localhost:{PORT}',
                f'http://127.0.0.1:{PORT}',
            ]
            if external_port and external_port != str(PORT):
                allowed_origins.append(f'http://localhost:{external_port}')
                allowed_origins.append(f'http://127.0.0.1:{external_port}')
            # Also allow the Host header origin (handles any port mapping)
            host = self.headers.get('Host', '')
            if host:
                allowed_origins.append(f'http://{host}')
            if origin not in allowed_origins:
                self.send_response(403)
                self.send_header('Content-type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps({
                    'error': 'CSRF protection: request origin not allowed'
                }).encode())
                return

        if self.path == "/api/upload":
            content_type = self.headers["Content-Type"]
            if "multipart/form-data" not in content_type:
                self.send_error(400, "Invalid content type")
                return

            # Parse multipart form data
            boundary = content_type.split("boundary=")[1].encode()
            try:
                content_length = int(self.headers.get("Content-Length", 0))
            except (ValueError, TypeError):
                self.send_error(400, "Invalid or missing Content-Length header")
                return
            if content_length <= 0:
                self.send_error(400, "Missing Content-Length header")
                return

            # Read the entire body
            body = self.rfile.read(content_length)

            # Find file data
            parts = body.split(b"--" + boundary)
            file_data = None
            filename = None

            for part in parts:
                if b"Content-Disposition" in part and b"filename=" in part:
                    # Extract filename
                    match = re.search(b'filename="([^"]+)"', part)
                    if match:
                        filename = match.group(1).decode("utf-8")

                    # Extract file data (after double CRLF)
                    file_start = part.find(b"\r\n\r\n")
                    if file_start != -1:
                        file_data = part[file_start + 4 :]
                        # Remove trailing CRLF
                        file_data = file_data.rstrip(b"\r\n")

            if not filename or not file_data:
                self.send_error(400, "No file provided")
                return

            # === Upload validation ===
            # 1. Validate file extension
            fn_lower = filename.lower()
            allowed_extensions = ('.zip', '.tar.gz', '.tar.bz2', '.tgz')
            if not any(fn_lower.endswith(ext) for ext in allowed_extensions):
                self.send_error(400,
                    f"Invalid file type. Allowed: {', '.join(allowed_extensions)}")
                return

            # 2. Validate file size (max 500MB)
            max_upload_size = 500 * 1024 * 1024
            if len(file_data) > max_upload_size:
                self.send_error(400, "File too large. Maximum upload size: 500MB")
                return

            # 3. Validate magic bytes match file type
            magic_valid = False
            if file_data[:2] == b'PK' and fn_lower.endswith('.zip'):
                magic_valid = True
            elif file_data[:2] == b'\x1f\x8b' and (
                fn_lower.endswith('.tar.gz') or fn_lower.endswith('.tgz')):
                magic_valid = True
            elif file_data[:3] == b'BZh' and fn_lower.endswith('.tar.bz2'):
                magic_valid = True
            if not magic_valid:
                self.send_error(400,
                    "File content does not match extension (invalid magic bytes)")
                return

            # Save file
            safe_filename = re.sub(r"[^\w\-\.]", "", filename)
            filepath = os.path.join(UPLOAD_FOLDER, safe_filename)

            # Handle duplicate uploads - remove old file if exists
            if os.path.exists(filepath):
                try:
                    os.remove(filepath)
                except Exception:
                    # If can't remove, add timestamp to make unique
                    name_parts = safe_filename.rsplit(".", 1)
                    if len(name_parts) == 2:
                        safe_filename = (
                            f"{name_parts[0]}-{int(time.time())}.{name_parts[1]}"
                        )
                    else:
                        safe_filename = f"{safe_filename}-{int(time.time())}"
                    filepath = os.path.join(UPLOAD_FOLDER, safe_filename)

            with open(filepath, "wb") as f:
                f.write(file_data)

            # Create job
            # Extract clean client name from various hosting backup patterns
            client_name = safe_filename
            # Strip file extensions first
            client_name = re.sub(r"\.(zip|tar\.gz|tar\.bz2|tar|gz)$", "", client_name)
            # WP Engine pattern: site-archive-{name}-{env}-{timestamp}-{hash}
            wp_engine_match = re.match(
                r"^site-archive-(.+?)-(live|staging|dev|production)-\d{10,}-[A-Za-z0-9]+",
                client_name,
            )
            if wp_engine_match:
                client_name = wp_engine_match.group(1)
            else:
                # Generic hosting suffixes
                client_name = re.sub(
                    r"[-_](backup|wpengine|flywheel|kinsta).*$",
                    "",
                    client_name,
                )
            client_name = re.sub(r"[^a-zA-Z0-9-]", "", client_name)

            global job_id_counter
            job_id = f"{client_name}-{job_id_counter}"
            print(f"🆔 Creating new job: {job_id} (counter was: {job_id_counter})")
            job_id_counter += 1

            job = AuditJob(job_id, client_name, filepath)
            audit_jobs[job_id] = job
            save_jobs()  # Persist new job

            # Start audit in background
            thread = threading.Thread(target=run_audit, args=(job,))
            thread.daemon = True
            thread.start()

            # Send response
            self.send_response(200)
            self.send_header("Content-type", "application/json")
            self.end_headers()
            response = {
                "job_id": job_id,
                "client_name": client_name,
                "message": "File uploaded successfully. Audit started.",
            }
            self.wfile.write(json.dumps(response).encode())

        elif self.path.startswith("/api/reports/") and self.path.endswith(
            "/standalone-html"
        ):
            # Extract job_id from path
            job_id = self.path.replace("/api/reports/", "").replace(
                "/standalone-html", ""
            )

            # Try to find the report directory - handle both short job IDs and full directory names
            report_file = None
            reports_dir = None

            # First check if job exists in memory
            if job_id in audit_jobs:
                job = audit_jobs[job_id]
                if job.reports_dir:
                    reports_dir = job.reports_dir
                    report_file = os.path.join(reports_dir, "security-report.json")

            # If not found, try to match by pattern in security-audit-reports directory
            if not report_file or not os.path.exists(report_file):
                # Extract client name from job_id (e.g., "bolteglasscomau-110325" from "bolteglasscomau-110325-80")
                client_pattern = (
                    "-".join(job_id.split("-")[:-1]) if "-" in job_id else job_id
                )

                # Look for matching directories
                reports_base = Path("security-audit-reports")
                if reports_base.exists():
                    # Find directories that start with the client pattern
                    matching_dirs = list(reports_base.glob(f"{client_pattern}*"))

                    # Sort by modification time to get the most recent
                    matching_dirs.sort(key=lambda x: x.stat().st_mtime, reverse=True)

                    if matching_dirs:
                        reports_dir = str(matching_dirs[0])
                        report_file = os.path.join(reports_dir, "security-report.json")

            if not report_file or not os.path.exists(report_file):
                self.send_error(404, "Report not found")
                return

            try:
                # Import the standalone report generator
                import generate_standalone_report

                # Generate the standalone HTML
                output_path = generate_standalone_report.generate_standalone_html(
                    report_file
                )

                # Create a relative URL for the generated file
                # The file is saved in the job's reports directory
                filename = os.path.basename(output_path)

                # Return JSON response with the file path
                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()

                response = {
                    "success": True,
                    "filename": filename,
                    "download_url": f"/api/reports/{job_id}/download/{filename}",
                }
                self.wfile.write(json.dumps(response).encode("utf-8"))

            except Exception as e:
                self.send_error(500, f"Error generating report: {str(e)}")

        elif self.path == "/api/fix/preview":
            # Read POST body
            try:
                content_length = int(self.headers.get("Content-Length", 0))
            except (ValueError, TypeError):
                self.send_error(400, "Invalid or missing Content-Length header")
                return
            post_data = json.loads(self.rfile.read(content_length).decode("utf-8"))

            job_id = post_data.get("job_id")
            issue = post_data.get("issue")

            if not job_id or not issue:
                self.send_error(400, "Missing job_id or issue data")
                return

            if job_id not in audit_jobs:
                self.send_error(404, "Job not found")
                return

            job = audit_jobs[job_id]

            # Validate WordPress path exists
            if not job.wordpress_path:
                self.send_error(
                    400,
                    "WordPress path not found for this job. Please re-run the audit.",
                )
                return

            try:
                import importlib
                import sys

                # Force reload modules to pick up code changes
                if "fix_engine" in sys.modules:
                    importlib.reload(sys.modules["fix_engine"])
                if "auto_fix_classifier" in sys.modules:
                    importlib.reload(sys.modules["auto_fix_classifier"])

                from fix_engine import FixEngine

                engine = FixEngine(job.wordpress_path)
                preview_data = engine.preview_fix(issue)

                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(preview_data).encode())
            except ValueError as e:
                self.send_error(400, f"Invalid WordPress path: {str(e)}")
            except Exception as e:
                self.send_error(500, f"Error previewing fix: {str(e)}")

        elif self.path == "/api/fix/apply":
            # Read POST body
            try:
                content_length = int(self.headers.get("Content-Length", 0))
            except (ValueError, TypeError):
                self.send_error(400, "Invalid or missing Content-Length header")
                return
            post_data = json.loads(self.rfile.read(content_length).decode("utf-8"))

            job_id = post_data.get("job_id")
            issues = post_data.get("issues", [])

            if not job_id or not issues:
                self.send_error(400, "Missing job_id or issues data")
                return

            if job_id not in audit_jobs:
                self.send_error(404, "Job not found")
                return

            job = audit_jobs[job_id]

            # Validate WordPress path exists
            if not job.wordpress_path:
                self.send_error(
                    400,
                    "WordPress path not found for this job. Please re-run the audit.",
                )
                return

            try:
                import importlib
                import sys

                # Force reload modules to pick up code changes
                if "fix_engine" in sys.modules:
                    importlib.reload(sys.modules["fix_engine"])
                if "auto_fix_classifier" in sys.modules:
                    importlib.reload(sys.modules["auto_fix_classifier"])
                if "report_parser" in sys.modules:
                    importlib.reload(sys.modules["report_parser"])

                from fix_engine import FixEngine

                engine = FixEngine(job.wordpress_path)

                # Create backup first
                backup_result = engine.create_backup(f"{job.client_name}-pre-fix")

                if not backup_result["success"]:
                    self.send_error(500, f"Backup failed: {backup_result.get('error')}")
                    return

                # Apply fixes
                fix_results = engine.apply_batch_fixes(issues)
                fix_results["backup_path"] = backup_result["backup_path"]

                # Save fix session to job history
                fix_session = {
                    "timestamp": datetime.now().isoformat(),
                    "total": fix_results["total"],
                    "applied": fix_results["applied"],
                    "failed": fix_results["failed"],
                    "skipped": fix_results["skipped"],
                    "backup_path": backup_result["backup_path"],
                    "backup_size_mb": backup_result["size_mb"],
                }

                job.fix_history.append(fix_session)
                job.last_fix_session = fix_session
                save_jobs()  # Persist fix history

                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(fix_results).encode())
            except ValueError as e:
                self.send_error(400, f"Invalid WordPress path: {str(e)}")
            except Exception as e:
                import traceback

                error_detail = traceback.format_exc()
                print(f"Error applying fixes: {error_detail}")
                self.send_error(500, f"Error applying fixes: {str(e)}")

        elif self.path.startswith("/api/fix/create-package/"):
            # Create modified files package for download
            job_id = self.path.split("/")[4]

            if job_id not in audit_jobs:
                self.send_error(404, "Job not found")
                return

            job = audit_jobs[job_id]

            # Read POST body for fix results
            try:
                content_length = int(self.headers.get("Content-Length", 0))
            except (ValueError, TypeError):
                self.send_error(400, "Invalid or missing Content-Length header")
                return
            post_data = json.loads(self.rfile.read(content_length).decode("utf-8"))
            fix_results = post_data.get("fix_results")
            all_issues = post_data.get("all_issues", [])

            if not fix_results:
                self.send_error(400, "Fix results required")
                return

            try:
                # Force reload modules to pick up code changes
                import importlib
                import sys

                if "fix_engine" in sys.modules:
                    importlib.reload(sys.modules["fix_engine"])

                from fix_engine import FixEngine

                engine = FixEngine(job.wordpress_path)

                # Create package with all issues context for complete instructions
                package_result = engine.create_modified_files_package(
                    fix_results, all_issues=all_issues
                )

                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(package_result).encode())
            except ValueError as e:
                self.send_error(400, f"Invalid request: {str(e)}")
            except Exception as e:
                import traceback

                error_detail = traceback.format_exc()
                print(f"Error creating package: {error_detail}")
                self.send_error(500, f"Error creating package: {str(e)}")

        elif self.path.startswith("/api/verify/"):
            # Run verification scan after fixes
            job_id = self.path.split("/")[3]

            if job_id not in audit_jobs:
                self.send_error(404, "Job not found")
                return

            job = audit_jobs[job_id]

            # Read POST body for modified files list
            try:
                content_length = int(self.headers.get("Content-Length", 0))
            except (ValueError, TypeError):
                self.send_error(400, "Invalid or missing Content-Length header")
                return
            post_data = json.loads(self.rfile.read(content_length).decode("utf-8"))
            modified_files = post_data.get("modified_files", [])

            try:
                # Create modified files JSON for verification script
                modified_files_json = None
                if modified_files:
                    modified_files_json = os.path.join(
                        "temp", f"{job_id}-modified.json"
                    )
                    os.makedirs("temp", exist_ok=True)
                    with open(modified_files_json, "w") as f:
                        json.dump({"files": modified_files}, f)

                # Check if verification script exists
                verify_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "verify-fixes.sh")
                if not os.path.exists(verify_script):
                    # Fallback: basic file existence verification
                    verification_results = []
                    for mf in modified_files:
                        full_path = os.path.join(job.wordpress_path, mf) if job.wordpress_path else mf
                        exists = os.path.exists(full_path)
                        verification_results.append({
                            "file": mf,
                            "exists": exists,
                            "status": "verified" if exists else "missing"
                        })
                    job.logs.append(f"Built-in verification completed: {len(verification_results)} files checked")

                    self.send_response(200)
                    self.send_header("Content-type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        json.dumps(
                            {
                                "success": True,
                                "message": "Built-in verification completed (verify-fixes.sh not found)",
                                "job_id": job_id,
                                "results": verification_results,
                            }
                        ).encode()
                    )
                    return

                # Run verification script in background
                def run_verification():
                    cmd = [
                        "bash",
                        verify_script,
                        job.client_name,
                        job.wordpress_path,
                    ]
                    if modified_files_json:
                        cmd.append(modified_files_json)

                    result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
                    job.logs.append(
                        f"Verification scan completed with exit code {result.returncode}"
                    )

                thread = threading.Thread(target=run_verification)
                thread.daemon = True
                thread.start()

                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps(
                        {
                            "success": True,
                            "message": "Verification scan started",
                            "job_id": job_id,
                        }
                    ).encode()
                )

            except Exception as e:
                self.send_error(500, f"Error starting verification: {str(e)}")

        elif self.path == "/api/wpscan/proxy":
            # Server-side WPScan API proxy — keeps API key off the client
            # Rate limiting
            client_ip = self.client_address[0] if self.client_address else "unknown"
            if not _check_rate_limit(f"wpscan:{client_ip}"):
                self.send_response(429)
                self.send_header("Content-type", "application/json")
                self.send_header("Retry-After", "60")
                self.end_headers()
                self.wfile.write(json.dumps({
                    "error": f"Rate limit exceeded. Max {WPSCAN_RATE_LIMIT} requests per {WPSCAN_RATE_WINDOW}s."
                }).encode())
                return

            content_length = int(self.headers.get("Content-Length", 0))
            post_data = json.loads(self.rfile.read(content_length).decode("utf-8"))
            wpscan_path = post_data.get("path", "")

            if not WPSCAN_API_KEY:
                self.send_response(503)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({
                    "error": "WPScan API key not configured. Add wpscan_api_key to config.json."
                }).encode())
                return

            # Validate path: only allow plugins/{slug} or themes/{slug}
            import re as _re
            if not _re.match(r'^(plugins|themes)/[a-zA-Z0-9_-]+$', wpscan_path):
                self.send_error(400, "Invalid WPScan path. Expected: plugins/{slug} or themes/{slug}")
                return

            try:
                wpscan_url = f"https://wpscan.com/api/v3/{wpscan_path}"
                req = urllib.request.Request(wpscan_url, headers={
                    "Authorization": f"Token token={WPSCAN_API_KEY}",
                    "User-Agent": "WPSecurityAudit/1.0",
                })
                with urllib.request.urlopen(req, timeout=10) as resp:
                    response_data = resp.read()

                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(response_data)

            except urllib.error.HTTPError as e:
                self.send_response(e.code)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                error_body = e.read().decode("utf-8", errors="replace") if e.fp else ""
                self.wfile.write(json.dumps({
                    "error": f"WPScan API error: {e.code} {e.reason}",
                    "detail": error_body
                }).encode())

            except Exception as e:
                self.send_response(502)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({
                    "error": f"Failed to reach WPScan API: {str(e)}"
                }).encode())

            return

        elif self.path == "/api/backup/create":
            # Create a clean backup after fixes
            try:
                content_length = int(self.headers.get("Content-Length", 0))
            except (ValueError, TypeError):
                self.send_error(400, "Invalid or missing Content-Length header")
                return
            post_data = json.loads(self.rfile.read(content_length).decode("utf-8"))

            job_id = post_data.get("job_id")
            backup_name = post_data.get("name", "clean-backup")

            if not job_id:
                self.send_error(400, "Missing job_id")
                return

            if job_id not in audit_jobs:
                self.send_error(404, "Job not found")
                return

            job = audit_jobs[job_id]

            # Validate WordPress path exists
            if not job.wordpress_path:
                self.send_error(400, "WordPress path not found for this job")
                return

            try:
                import importlib
                import sys

                # Force reload modules to pick up code changes
                if "fix_engine" in sys.modules:
                    importlib.reload(sys.modules["fix_engine"])
                if "auto_fix_classifier" in sys.modules:
                    importlib.reload(sys.modules["auto_fix_classifier"])

                from fix_engine import FixEngine

                engine = FixEngine(job.wordpress_path)

                # Create backup with custom name
                backup_result = engine.create_backup(
                    f"{job.client_name}-{backup_name}.zip"
                )

                if not backup_result["success"]:
                    self.send_error(500, f"Backup failed: {backup_result.get('error')}")
                    return

                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps(
                        {
                            "success": True,
                            "backup_path": backup_result["backup_path"],
                            "size_mb": backup_result["size_mb"],
                            "download_url": f"/download/backup/{os.path.basename(backup_result['backup_path'])}",
                        }
                    ).encode()
                )

            except ValueError as e:
                self.send_error(400, f"Invalid WordPress path: {str(e)}")
            except Exception as e:
                import traceback

                error_detail = traceback.format_exc()
                print(f"Error creating backup: {error_detail}")
                self.send_error(500, f"Error creating backup: {str(e)}")

        elif self.path == "/api/rollback":
            # Rollback WordPress installation to a backup
            content_length = int(self.headers.get("Content-Length", 0))
            post_data = json.loads(self.rfile.read(content_length).decode("utf-8"))

            job_id = post_data.get("job_id")
            backup_path = post_data.get("backup_path")

            if not job_id or not backup_path:
                self.send_error(400, "Missing job_id or backup_path")
                return

            if job_id not in audit_jobs:
                self.send_error(404, "Job not found")
                return

            job = audit_jobs[job_id]

            if not getattr(job, 'wordpress_path', None):
                self.send_error(400, "WordPress path not found for this job")
                return

            # Validate backup_path is within the expected backups directory
            backup_resolved = os.path.realpath(backup_path)
            wp_resolved = os.path.realpath(job.wordpress_path)
            backups_dir = os.path.join(wp_resolved, "backups")

            # Allow backups in job wordpress_path/backups/ or in the project backups/ dir
            project_backups = os.path.realpath(os.path.join(
                os.path.dirname(os.path.abspath(__file__)), "backups"))

            if not (backup_resolved.startswith(backups_dir + os.sep)
                    or backup_resolved.startswith(project_backups + os.sep)):
                self.send_error(403, "Access denied: backup path is outside allowed directories")
                return

            if not os.path.exists(backup_path):
                self.send_error(404, f"Backup file not found: {os.path.basename(backup_path)}")
                return

            try:
                from fix_engine import FixEngine
                engine = FixEngine(job.wordpress_path)
                result = engine.rollback(backup_path)

                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(result).encode())

            except Exception as e:
                import traceback
                print(f"Error during rollback: {traceback.format_exc()}")
                self.send_error(500, f"Rollback failed: {str(e)}")

        elif self.path.startswith("/api/resume/"):
            # Resume an interrupted audit
            job_id = self.path.split("/")[3]

            # Load checkpoint
            checkpoint = AuditJob.load_checkpoint(job_id)

            if not checkpoint:
                self.send_error(404, "No checkpoint found for this job")
                return

            # Create new job from checkpoint
            job = AuditJob(job_id, checkpoint["client_name"], "")
            job.wordpress_path = checkpoint["wordpress_path"]
            job.reports_dir = checkpoint["reports_dir"]
            job.completed_stages = checkpoint["completed_stages"]
            job.status = "running"
            job.progress = checkpoint["progress"]

            audit_jobs[job_id] = job
            save_jobs()  # Persist resumed job

            # Resume audit from last completed stage
            def resume_audit():
                job.logs.append(f"Resuming from stage {len(job.completed_stages) + 1}")

                # Use orchestrator if available
                if ORCHESTRATOR_AVAILABLE and job.wordpress_path:
                    script_dir = Path(__file__).parent
                    wp_dir = Path(job.wordpress_path)
                    run_audit_with_orchestrator(job, wp_dir, script_dir)
                else:
                    # Fallback: use bash script
                    cmd = [
                        "bash",
                        "wp-security-audit.sh",
                        job.client_name,
                        job.wordpress_path,
                    ]
                    result = subprocess.run(cmd, capture_output=True, text=True)

                    if result.returncode == 0:
                        job.status = "completed"
                        job.progress = 100
                    else:
                        job.status = "failed"
                        job.error = f"Exit code {result.returncode}"

                    job.end_time = datetime.now()
                    save_jobs()  # Persist final status

            thread = threading.Thread(target=resume_audit)
            thread.daemon = True
            thread.start()

            self.send_response(200)
            self.send_header("Content-type", "application/json")
            self.end_headers()
            self.wfile.write(
                json.dumps(
                    {"success": True, "message": "Audit resumed", "job_id": job_id}
                ).encode()
            )

        elif self.path == "/api/claude/test":
            # Test Claude CLI connection
            try:
                result = subprocess.run(
                    ["/c/Users/Hardy/.local/bin/claude", "--version"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )

                authenticated = result.returncode == 0
                version = result.stdout.strip() if authenticated else None

                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps(
                        {
                            "authenticated": authenticated,
                            "version": version,
                            "message": "Claude CLI is working"
                            if authenticated
                            else "Claude CLI not available",
                        }
                    ).encode()
                )

            except Exception as e:
                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps(
                        {
                            "authenticated": False,
                            "error": str(e),
                            "message": "Claude CLI not found or not working",
                        }
                    ).encode()
                )

        elif self.path.startswith("/api/cancel/"):
            # Cancel a running audit
            job_id = self.path.split("/")[3]

            if job_id not in audit_jobs:
                self.send_error(404, "Job not found")
                return

            job = audit_jobs[job_id]

            if job.status != "running":
                self.send_error(400, "Job is not running")
                return

            # Set cancelled flag - the run_audit loop will handle termination
            job.cancelled = True

            self.send_response(200)
            self.send_header("Content-type", "application/json")
            self.end_headers()
            self.wfile.write(
                json.dumps(
                    {
                        "success": True,
                        "message": "Audit cancellation initiated",
                        "job_id": job_id,
                    }
                ).encode()
            )

        elif self.path.startswith("/api/job/") and "/delete-component" in self.path:
            # Delete a component (plugin or theme)
            # Extract job ID from path: /api/job/{job_id}/delete-component
            parts = self.path.split("/")
            job_id = parts[3] if len(parts) > 3 else None

            if not job_id or job_id not in audit_jobs:
                self.send_error(404, "Job not found")
                return

            # Get the request body
            try:
                content_length = int(self.headers.get("Content-Length", 0))
            except (ValueError, TypeError):
                self.send_error(400, "Invalid or missing Content-Length header")
                return
            post_data = self.rfile.read(content_length)

            try:
                data = json.loads(post_data.decode("utf-8"))
                component_type = data.get("component_type")
                component_name = data.get("component_name")
                component_path = data.get("component_path")

                if not all([component_type, component_name, component_path]):
                    self.send_error(400, "Missing required parameters")
                    return

                # Validate component_type is expected
                allowed_types = {"plugin", "theme", "mu-plugin"}
                if component_type not in allowed_types:
                    self.send_error(400, f"Invalid component_type. Must be one of: {', '.join(allowed_types)}")
                    return

                # Get the job's WordPress path - REQUIRED for path validation
                job = audit_jobs[job_id]
                if not getattr(job, 'wordpress_path', None) or not os.path.exists(job.wordpress_path):
                    self.send_error(400, "WordPress path not found for this job. Cannot safely delete components.")
                    return

                # === PATH TRAVERSAL PROTECTION ===
                # 1. Reject absolute paths
                if component_path.startswith("/") or component_path.startswith("\\"):
                    self.send_error(400, "Absolute paths are not allowed")
                    return

                # 2. Reject path traversal attempts
                if ".." in component_path:
                    self.send_error(400, "Path traversal (..) is not allowed")
                    return

                # 3. Build full path ONLY from job's wordpress_path + relative component_path
                full_path = os.path.normpath(os.path.join(job.wordpress_path, component_path))

                # 4. Verify the resolved path is still within the job's wordpress_path
                wp_path_resolved = os.path.realpath(job.wordpress_path)
                full_path_resolved = os.path.realpath(full_path)

                if not full_path_resolved.startswith(wp_path_resolved + os.sep) and full_path_resolved != wp_path_resolved:
                    self.send_error(403, "Access denied: path is outside the WordPress installation")
                    return

                # 5. Verify path is within expected wp-content subdirectories
                rel_from_wp = os.path.relpath(full_path_resolved, wp_path_resolved)
                allowed_prefixes = ("wp-content/plugins/", "wp-content/themes/", "wp-content/mu-plugins/")
                if not any(rel_from_wp.startswith(prefix) for prefix in allowed_prefixes):
                    self.send_error(403, "Access denied: can only delete components in wp-content/plugins/, wp-content/themes/, or wp-content/mu-plugins/")
                    return

                # 6. Sanitize component_name for backup directory name
                safe_name = "".join(c for c in component_name if c.isalnum() or c in "-_.")[:100]
                if not safe_name:
                    safe_name = "component"

                # Create backup before deletion
                backup_path = f"backups/{job_id}/{safe_name}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
                os.makedirs(backup_path, exist_ok=True)

                success = False
                error_msg = None

                try:
                    if os.path.exists(full_path):
                        # Copy to backup first
                        if os.path.isdir(full_path):
                            shutil.copytree(
                                full_path,
                                os.path.join(backup_path, os.path.basename(full_path)),
                            )
                        else:
                            shutil.copy2(full_path, backup_path)

                        # Delete the component
                        if os.path.isdir(full_path):
                            shutil.rmtree(full_path)
                        else:
                            os.remove(full_path)

                        success = True
                        print(
                            f"✅ Deleted {component_type} '{component_name}' at {component_path}"
                        )
                    else:
                        error_msg = f"Component path not found: {component_path}"
                except Exception as e:
                    error_msg = str(e)
                    print(f"❌ Failed to delete component: {e}")

                # Send response
                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps(
                        {
                            "success": success,
                            "component_type": component_type,
                            "component_name": component_name,
                            "backup_path": backup_path if success else None,
                            "error": error_msg,
                        }
                    ).encode()
                )

            except json.JSONDecodeError:
                self.send_error(400, "Invalid JSON")
                return

        elif self.path.startswith("/api/job/") and "/auto-fix" in self.path:
            # Auto-fix issues
            # Extract job ID from path: /api/job/{job_id}/auto-fix
            parts = self.path.split("/")
            job_id = parts[3] if len(parts) > 3 else None

            if not job_id or job_id not in audit_jobs:
                self.send_error(404, "Job not found")
                return

            # Get the request body
            try:
                content_length = int(self.headers.get("Content-Length", 0))
            except (ValueError, TypeError):
                self.send_error(400, "Invalid or missing Content-Length header")
                return
            post_data = self.rfile.read(content_length)

            try:
                data = json.loads(post_data.decode("utf-8"))
                issue_ids = data.get("issue_ids", [])

                if not issue_ids:
                    self.send_error(400, "No issue IDs provided")
                    return

                # Load the security report for this job
                report_path = f"security-audit-reports/{job_id}/security-report.json"
                if not os.path.exists(report_path):
                    self.send_error(404, "Security report not found")
                    return

                with open(report_path, "r") as f:
                    report = json.load(f)

                issues = report.get("issues", [])
                fixed_count = 0
                failed_count = 0
                results = []

                for issue_id in issue_ids:
                    # Find the issue in the report
                    issue = next((i for i in issues if i.get("id") == issue_id), None)

                    if not issue:
                        results.append(
                            {
                                "issue_id": issue_id,
                                "success": False,
                                "error": "Issue not found",
                            }
                        )
                        failed_count += 1
                        continue

                    # Check if issue is auto-fixable
                    if not issue.get("auto_fixable"):
                        results.append(
                            {
                                "issue_id": issue_id,
                                "success": False,
                                "error": "Issue is not auto-fixable",
                            }
                        )
                        failed_count += 1
                        continue

                    # Apply auto-fix based on issue category
                    fix_applied = False
                    error = None
                    job = audit_jobs[job_id]
                    wp_path = getattr(job, 'wordpress_path', None)

                    try:
                        category = issue.get("category", "")
                        fix_type = issue.get("fix_type", "")

                        if category == "file_permissions":
                            # Fix file permissions
                            file_path = issue.get("file_path") or issue.get("file")
                            if file_path and wp_path:
                                full_path = os.path.join(wp_path, file_path)
                                if os.path.exists(full_path):
                                    recommended = issue.get("recommended_permissions", 0o644)
                                    if isinstance(recommended, str):
                                        recommended = int(recommended, 8)
                                    os.chmod(full_path, recommended)
                                    fix_applied = True
                                else:
                                    error = f"File not found: {file_path}"
                            elif file_path and os.path.exists(file_path):
                                os.chmod(file_path, 0o644)
                                fix_applied = True
                            else:
                                error = "File path not found"

                        elif category == "malware" or category == "backdoor" or fix_type == "delete":
                            # Delete malicious files/plugins
                            file_path = issue.get("file_path") or issue.get("file")
                            if file_path and wp_path:
                                full_path = os.path.join(wp_path, file_path)
                                # Verify path is within wordpress installation
                                real_wp = os.path.realpath(wp_path)
                                real_target = os.path.realpath(full_path)
                                if not real_target.startswith(real_wp + os.sep):
                                    error = "Path traversal attempt blocked"
                                elif os.path.isdir(full_path):
                                    shutil.rmtree(full_path)
                                    fix_applied = True
                                elif os.path.isfile(full_path):
                                    os.remove(full_path)
                                    fix_applied = True
                                else:
                                    fix_applied = True  # Already gone
                            else:
                                error = "File path or WordPress path not available"

                        elif category == "configuration" or fix_type == "code_patch":
                            # Apply code patch if fix_code is provided
                            file_path = issue.get("file_path") or issue.get("file")
                            fix_code = issue.get("fix_code")
                            current_code = issue.get("current_code")
                            if file_path and fix_code and current_code and wp_path:
                                full_path = os.path.join(wp_path, file_path)
                                if os.path.exists(full_path):
                                    with open(full_path, 'r', encoding='utf-8', errors='ignore') as f:
                                        content = f.read()
                                    if current_code in content:
                                        content = content.replace(current_code, fix_code, 1)
                                        with open(full_path, 'w', encoding='utf-8') as f:
                                            f.write(content)
                                        fix_applied = True
                                    else:
                                        error = "Current code pattern not found in file"
                                else:
                                    error = f"File not found: {file_path}"
                            else:
                                error = "Missing file_path, fix_code, or current_code for code patch"

                        elif fix_type == "delete_plugin":
                            # Delete entire plugin directory
                            file_path = issue.get("file_path") or issue.get("file")
                            if file_path and wp_path:
                                full_path = os.path.join(wp_path, file_path)
                                real_wp = os.path.realpath(wp_path)
                                real_target = os.path.realpath(full_path)
                                if not real_target.startswith(real_wp + os.sep):
                                    error = "Path traversal attempt blocked"
                                elif os.path.isdir(full_path):
                                    shutil.rmtree(full_path)
                                    fix_applied = True
                                elif os.path.isfile(full_path):
                                    os.remove(full_path)
                                    fix_applied = True
                                else:
                                    fix_applied = True  # Already removed
                            else:
                                error = "File path or WordPress path not available"

                        else:
                            error = f"No auto-fix handler for category: {category or fix_type or 'unknown'}"

                    except Exception as e:
                        error = str(e)

                    if fix_applied:
                        fixed_count += 1
                        results.append(
                            {
                                "issue_id": issue_id,
                                "success": True,
                                "message": f"Fixed: {issue.get('title')}",
                            }
                        )
                    else:
                        failed_count += 1
                        results.append(
                            {
                                "issue_id": issue_id,
                                "success": False,
                                "error": error or "Fix failed",
                            }
                        )

                # Send response
                self.send_response(200)
                self.send_header("Content-type", "application/json")
                self.end_headers()
                self.wfile.write(
                    json.dumps(
                        {
                            "success": fixed_count > 0,
                            "fixed_count": fixed_count,
                            "failed_count": failed_count,
                            "total_requested": len(issue_ids),
                            "results": results,
                        }
                    ).encode()
                )

            except json.JSONDecodeError:
                self.send_error(400, "Invalid JSON")
                return

        else:
            self.send_error(404, "Not found")

    def log_message(self, format, *args):
        # Suppress default logging
        pass


def get_html_page():
    return """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WP Security Audit</title>
    <link rel="icon" href="/favicon.ico" type="image/svg+xml">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }

        :root {
            --bg-primary: #0f172a;
            --bg-secondary: #1e293b;
            --bg-card: #1e293b;
            --bg-card-hover: #334155;
            --accent: #3b82f6;
            --accent-hover: #2563eb;
            --success: #10b981;
            --warning: #f59e0b;
            --danger: #ef4444;
            --text-primary: #f1f5f9;
            --text-secondary: #94a3b8;
            --text-muted: #64748b;
            --border-color: #334155;
            --upload-zone-bg: rgba(59, 130, 246, 0.05);
            --upload-zone-border: #3b82f6;
        }

        body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            background: var(--bg-primary);
            min-height: 100vh;
            padding: 24px;
            color: var(--text-primary);
        }

        @media (max-width: 768px) {
            body { padding: 16px; }
        }

        .container { max-width: 1000px; margin: 0 auto; }

        .header {
            text-align: center;
            margin-bottom: 32px;
            padding: 24px 0;
        }
        .logo {
            display: inline-flex;
            align-items: center;
            gap: 12px;
            margin-bottom: 8px;
        }
        .logo-icon {
            width: 48px;
            height: 48px;
            background: linear-gradient(135deg, var(--accent), #8b5cf6);
            border-radius: 12px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 24px;
        }
        .header h1 {
            font-size: 1.75rem;
            font-weight: 700;
            color: var(--text-primary);
        }
        .header p {
            color: var(--text-secondary);
            font-size: 0.95rem;
            margin-top: 8px;
        }

        .card {
            background: var(--bg-card);
            border-radius: 16px;
            border: 1px solid var(--border-color);
            padding: 24px;
            margin-bottom: 20px;
        }

        .upload-zone {
            border: 2px dashed var(--upload-zone-border);
            border-radius: 16px;
            padding: 48px 24px;
            text-align: center;
            cursor: pointer;
            background: var(--upload-zone-bg);
            transition: all 0.2s ease;
        }
        .upload-zone:hover {
            border-color: var(--accent-hover);
            background: rgba(59, 130, 246, 0.1);
        }
        .upload-zone.dragover {
            border-color: var(--accent);
            background: rgba(59, 130, 246, 0.15);
            transform: scale(1.01);
        }
        .upload-icon {
            font-size: 3rem;
            margin-bottom: 16px;
            filter: grayscale(0);
        }
        .upload-zone h2 {
            color: var(--text-primary);
            font-size: 1.25rem;
            font-weight: 600;
            margin-bottom: 8px;
        }
        .upload-zone p { color: var(--text-secondary); font-size: 0.9rem; }
        .upload-hint {
            display: inline-flex;
            align-items: center;
            gap: 8px;
            margin-top: 16px;
            padding: 8px 16px;
            background: var(--bg-secondary);
            border-radius: 8px;
            font-size: 0.8rem;
            color: var(--text-muted);
        }

        .upload-progress {
            width: 100%;
            max-width: 300px;
            margin: 16px auto;
        }
        .progress-bar {
            height: 8px;
            background: var(--bg-primary);
            border-radius: 4px;
            overflow: hidden;
        }
        .progress-fill {
            height: 100%;
            background: linear-gradient(90deg, var(--accent), #8b5cf6);
            border-radius: 4px;
            width: 0%;
            transition: width 0.3s ease;
        }
        .progress-text {
            text-align: center;
            font-size: 0.85rem;
            color: var(--text-secondary);
            margin-top: 8px;
        }
        .upload-zone.uploading {
            pointer-events: none;
            opacity: 0.9;
        }
        .kbd-hint {
            position: fixed;
            bottom: 20px;
            right: 20px;
            background: var(--bg-card);
            color: var(--text-primary);
            padding: 12px 20px;
            border-radius: 8px;
            border: 1px solid var(--border-color);
            opacity: 0;
            transform: translateY(10px);
            transition: all 0.3s ease;
            z-index: 1000;
        }
        .kbd-hint.show {
            opacity: 1;
            transform: translateY(0);
        }
        .btn {
            background: var(--accent);
            color: white;
            border: none;
            padding: 10px 20px;
            border-radius: 8px;
            cursor: pointer;
            font-size: 0.875rem;
            font-weight: 500;
            transition: all 0.2s;
        }
        .btn:hover { background: var(--accent-hover); }
        .btn-danger { background: var(--danger); }
        .btn-danger:hover { background: #dc2626; }
        .btn-success { background: var(--success); }
        .btn-small { padding: 6px 12px; font-size: 0.8rem; }

        .section-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 20px;
            flex-wrap: wrap;
            gap: 16px;
        }
        .section-title {
            font-size: 1.1rem;
            font-weight: 600;
            color: var(--text-primary);
        }
        .filter-controls {
            display: flex;
            gap: 8px;
            align-items: center;
            flex-wrap: wrap;
        }
        .filter-btn {
            background: transparent;
            border: 1px solid var(--border-color);
            color: var(--text-secondary);
            padding: 6px 14px;
            border-radius: 6px;
            cursor: pointer;
            font-size: 0.8rem;
            font-weight: 500;
            transition: all 0.2s;
        }
        .filter-btn.active {
            background: var(--accent);
            border-color: var(--accent);
            color: white;
        }
        .filter-btn:hover:not(.active) {
            border-color: var(--text-secondary);
            color: var(--text-primary);
        }
        .search-box {
            padding: 8px 14px;
            border: 1px solid var(--border-color);
            border-radius: 8px;
            font-size: 0.875rem;
            background: var(--bg-primary);
            color: var(--text-primary);
            min-width: 200px;
        }
        .search-box:focus {
            outline: none;
            border-color: var(--accent);
        }

        .job-item {
            background: var(--bg-primary);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 20px;
            margin-bottom: 12px;
            transition: all 0.2s ease;
        }
        .job-item:hover {
            border-color: var(--text-muted);
        }
        .job-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 16px;
            flex-wrap: wrap;
            gap: 12px;
        }
        .job-info { display: flex; align-items: center; gap: 12px; }
        .job-icon {
            width: 40px;
            height: 40px;
            background: var(--bg-card);
            border-radius: 10px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 1.2rem;
        }
        .job-title {
            font-size: 1rem;
            font-weight: 600;
            color: var(--text-primary);
        }
        .job-meta {
            font-size: 0.8rem;
            color: var(--text-muted);
            margin-top: 2px;
        }
        .job-actions { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }

        .status-badge {
            padding: 4px 12px;
            border-radius: 6px;
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        .status-queued { background: rgba(245, 158, 11, 0.15); color: #fbbf24; }
        .status-running { background: rgba(59, 130, 246, 0.15); color: #60a5fa; }
        .status-completed { background: rgba(16, 185, 129, 0.15); color: #34d399; }
        .status-failed { background: rgba(239, 68, 68, 0.15); color: #f87171; }
        .status-cancelled { background: rgba(107, 114, 128, 0.15); color: #9ca3af; }

        .progress-container {
            background: var(--bg-primary);
            border-radius: 8px;
            height: 8px;
            overflow: hidden;
            margin-bottom: 16px;
        }
        .progress-bar {
            background: linear-gradient(90deg, var(--accent), #8b5cf6);
            height: 100%;
            transition: width 0.3s ease;
            border-radius: 8px;
        }
        .progress-text {
            font-size: 0.8rem;
            color: var(--text-secondary);
            margin-bottom: 8px;
        }

        .logs-container {
            background: #0a0f1a;
            border-radius: 8px;
            padding: 16px;
            max-height: 200px;
            overflow-y: auto;
            font-family: 'SF Mono', 'Monaco', 'Consolas', monospace;
            font-size: 0.8rem;
            margin-top: 16px;
            border: 1px solid var(--border-color);
        }
        .log-line { color: var(--text-secondary); padding: 2px 0; line-height: 1.5; }
        .log-line.success { color: #34d399; }
        .log-line.error { color: #f87171; }

        .empty-state {
            text-align: center;
            padding: 60px 24px;
            color: var(--text-muted);
        }
        .empty-state-icon {
            font-size: 3rem;
            margin-bottom: 16px;
            opacity: 0.5;
        }
        .empty-state h3 {
            color: var(--text-secondary);
            font-size: 1.1rem;
            margin-bottom: 8px;
        }
        .empty-state p {
            font-size: 0.9rem;
        }

        .stats-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 12px;
            margin-bottom: 16px;
        }
        .stat-card {
            background: var(--bg-primary);
            border: 1px solid var(--border-color);
            padding: 16px;
            border-radius: 12px;
            text-align: center;
        }
        .stat-number {
            font-size: 1.75rem;
            font-weight: 700;
            color: var(--text-primary);
        }
        .stat-label {
            font-size: 0.8rem;
            color: var(--text-muted);
            margin-top: 4px;
        }
        .stat-card.running .stat-number { color: var(--accent); }
        .stat-card.completed .stat-number { color: var(--success); }
        .stat-card.failed .stat-number { color: var(--danger); }

        @media (max-width: 768px) {
            .stats-grid { grid-template-columns: repeat(2, 1fr); }
            .section-header { flex-direction: column; align-items: stretch; }
            .filter-controls { justify-content: flex-start; overflow-x: auto; }
            .job-header { flex-direction: column; align-items: flex-start; }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="logo">
                <div class="logo-icon">🛡️</div>
                <h1>WP Security Audit</h1>
            </div>
            <p>AI-powered vulnerability scanning for WordPress sites</p>
        </div>

        <div class="card">
            <input type="file" id="fileInput" accept=".zip,.tar,.tar.gz" style="display:none;">
            <div class="upload-zone" id="uploadZone">
                <div class="upload-icon" id="uploadIcon">📁</div>
                <h2 id="uploadTitle">Drop WordPress Backup Here</h2>
                <p id="uploadSubtitle">or click to browse files</p>
                <div class="upload-progress" id="uploadProgress" style="display:none;">
                    <div class="progress-bar">
                        <div class="progress-fill" id="progressFill"></div>
                    </div>
                    <div class="progress-text" id="progressText">0%</div>
                </div>
                <div class="upload-hint" id="uploadHint">
                    <span>💡</span>
                    <span>Supports .zip and .tar.gz from any WordPress host</span>
                </div>
            </div>
        </div>

        <div class="card" id="statsCard" style="display: none;">
            <div class="stats-grid">
                <div class="stat-card">
                    <div class="stat-number" id="statTotal">0</div>
                    <div class="stat-label">Total</div>
                </div>
                <div class="stat-card running">
                    <div class="stat-number" id="statRunning">0</div>
                    <div class="stat-label">Running</div>
                </div>
                <div class="stat-card completed">
                    <div class="stat-number" id="statCompleted">0</div>
                    <div class="stat-label">Completed</div>
                </div>
                <div class="stat-card failed">
                    <div class="stat-number" id="statFailed">0</div>
                    <div class="stat-label">Failed</div>
                </div>
            </div>
        </div>

        <div class="card">
            <div class="section-header">
                <div class="section-title">Audit Queue</div>
                <div class="filter-controls">
                    <input type="text" id="searchBox" class="search-box" placeholder="Search audits...">
                    <button class="filter-btn active" data-filter="all" onclick="filterJobs('all')">All</button>
                    <button class="filter-btn" data-filter="running" onclick="filterJobs('running')">Running</button>
                    <button class="filter-btn" data-filter="completed" onclick="filterJobs('completed')">Done</button>
                    <button class="filter-btn" data-filter="failed" onclick="filterJobs('failed')">Failed</button>
                </div>
            </div>
            <div id="jobsList"></div>
        </div>
    </div>

    <div id="kbdHint" class="kbd-hint"></div>

    <script src="/static/auth.js"></script>
    <script>
        const uploadZone = document.getElementById('uploadZone');
        const fileInput = document.getElementById('fileInput');
        const jobsList = document.getElementById('jobsList');
        const searchBox = document.getElementById('searchBox');
        const kbdHint = document.getElementById('kbdHint');

        // Global state for filtering
        let currentFilter = 'all';
        let allJobs = [];

        // Dark mode is always on (dark theme by default)

        // Filter jobs
        function filterJobs(filter) {
            currentFilter = filter;

            // Update active button
            document.querySelectorAll('.filter-btn').forEach(btn => {
                btn.classList.remove('active');
                if (btn.dataset.filter === filter) {
                    btn.classList.add('active');
                }
            });

            renderJobs();
        }

        // Search functionality
        searchBox.addEventListener('input', (e) => {
            renderJobs();
        });

        // Keyboard shortcuts
        document.addEventListener('keydown', (e) => {
            // Cmd/Ctrl + K: Focus search
            if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
                e.preventDefault();
                searchBox.focus();
                showHint('Search focused');
            }
            // Cmd/Ctrl + U: Upload file
            else if ((e.metaKey || e.ctrlKey) && e.key === 'u') {
                e.preventDefault();
                fileInput.click();
                showHint('Upload file dialog opened');
            }
            // ? key: Show shortcuts
            else if (e.key === '?') {
                e.preventDefault();
                showKeyboardShortcuts();
            }
            // 1-4: Quick filters
            else if (['1', '2', '3', '4'].includes(e.key) && !e.target.matches('input')) {
                const filters = ['all', 'running', 'completed', 'failed'];
                filterJobs(filters[parseInt(e.key) - 1]);
                showHint(`Filter: ${filters[parseInt(e.key) - 1]}`);
            }
        });

        function showHint(message) {
            kbdHint.textContent = message;
            kbdHint.classList.add('show');
            setTimeout(() => kbdHint.classList.remove('show'), 2000);
        }

        function showKeyboardShortcuts() {
            alert(`⌨️ Keyboard Shortcuts:\\n\\n` +
                `Cmd/Ctrl + K - Focus search\\n` +
                `Cmd/Ctrl + U - Upload file\\n` +
                `? - Show this help\\n` +
                `1 - Show all jobs\\n` +
                `2 - Show running jobs\\n` +
                `3 - Show completed jobs\\n` +
                `4 - Show failed jobs`
            );
        }

        // Drag and drop handlers (click is handled natively by <label>)
        uploadZone.addEventListener('dragover', (e) => {
            e.preventDefault();
            uploadZone.classList.add('dragover');
        });
        uploadZone.addEventListener('dragleave', () => uploadZone.classList.remove('dragover'));
        uploadZone.addEventListener('drop', (e) => {
            e.preventDefault();
            uploadZone.classList.remove('dragover');
            if (e.dataTransfer.files[0]) uploadFile(e.dataTransfer.files[0]);
        });
        fileInput.addEventListener('change', (e) => {
            console.log('File input changed:', e.target.files);
            if (e.target.files && e.target.files[0]) {
                console.log('File selected:', e.target.files[0].name);
                uploadFile(e.target.files[0]);
            } else {
                console.log('No file selected');
            }
        });

        // Click handler for upload zone
        uploadZone.addEventListener('click', () => {
            console.log('Upload zone clicked - opening file dialog');
            fileInput.click();
        });

        // Log when page loads to confirm JS is running
        console.log('WP Security Audit UI initialized');
        console.log('fileInput element:', fileInput);
        console.log('uploadZone element:', uploadZone);

        function uploadFile(file) {
            console.log('uploadFile called with:', file.name, file.size);

            // Get UI elements
            const uploadIcon = document.getElementById('uploadIcon');
            const uploadTitle = document.getElementById('uploadTitle');
            const uploadSubtitle = document.getElementById('uploadSubtitle');
            const uploadProgress = document.getElementById('uploadProgress');
            const progressFill = document.getElementById('progressFill');
            const progressText = document.getElementById('progressText');
            const uploadHint = document.getElementById('uploadHint');

            // Store original values
            const originalIcon = uploadIcon.textContent;
            const originalTitle = uploadTitle.textContent;
            const originalSubtitle = uploadSubtitle.textContent;

            // Show uploading state immediately
            uploadZone.classList.add('uploading');
            uploadIcon.textContent = '⬆️';
            uploadTitle.textContent = 'Uploading...';
            uploadSubtitle.textContent = file.name + ' (' + formatFileSize(file.size) + ')';
            uploadHint.style.display = 'none';
            uploadProgress.style.display = 'block';
            progressFill.style.width = '0%';
            progressText.textContent = '0%';

            // Create XHR for progress tracking
            const xhr = new XMLHttpRequest();
            const formData = new FormData();
            formData.append('file', file);

            // Progress handler
            xhr.upload.addEventListener('progress', (e) => {
                if (e.lengthComputable) {
                    const percent = Math.round((e.loaded / e.total) * 100);
                    progressFill.style.width = percent + '%';
                    progressText.textContent = percent + '% (' + formatFileSize(e.loaded) + ' / ' + formatFileSize(e.total) + ')';
                    console.log('Upload progress:', percent + '%');
                }
            });

            // Load handler (upload complete)
            xhr.addEventListener('load', () => {
                console.log('Upload complete, status:', xhr.status);
                try {
                    const data = JSON.parse(xhr.responseText);
                    if (xhr.status === 200) {
                        uploadIcon.textContent = '✅';
                        uploadTitle.textContent = 'Audit Started!';
                        uploadSubtitle.textContent = data.client_name;
                        progressFill.style.width = '100%';
                        progressText.textContent = 'Complete!';
                        loadJobs();
                    } else {
                        uploadIcon.textContent = '❌';
                        uploadTitle.textContent = 'Upload Failed';
                        uploadSubtitle.textContent = data.error || 'Unknown error';
                    }
                } catch (e) {
                    uploadIcon.textContent = '❌';
                    uploadTitle.textContent = 'Upload Failed';
                    uploadSubtitle.textContent = 'Server error';
                }
                resetUploadUI();
            });

            // Error handler
            xhr.addEventListener('error', () => {
                console.error('Upload network error');
                uploadIcon.textContent = '❌';
                uploadTitle.textContent = 'Network Error';
                uploadSubtitle.textContent = 'Check your connection';
                resetUploadUI();
            });

            // Reset UI after delay
            function resetUploadUI() {
                setTimeout(() => {
                    uploadZone.classList.remove('uploading');
                    uploadIcon.textContent = originalIcon;
                    uploadTitle.textContent = originalTitle;
                    uploadSubtitle.textContent = originalSubtitle;
                    uploadProgress.style.display = 'none';
                    uploadHint.style.display = '';
                    fileInput.value = '';
                }, 3000);
            }

            // Send the request
            xhr.open('POST', '/api/upload');
            xhr.send(formData);
            console.log('XHR request sent');
        }

        function formatFileSize(bytes) {
            if (bytes < 1024) return bytes + ' B';
            if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
            return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
        }

        async function loadJobs() {
            try {
                const response = await fetch('/api/jobs');
                allJobs = await response.json();
                updateStats();
                renderJobs();
            } catch (error) {
                console.error('Failed to load jobs:', error);
            }
        }

        function updateStats() {
            const stats = {
                total: allJobs.length,
                running: allJobs.filter(j => j.status === 'running' || j.status === 'queued').length,
                completed: allJobs.filter(j => j.status === 'completed').length,
                failed: allJobs.filter(j => j.status === 'failed').length
            };

            document.getElementById('statTotal').textContent = stats.total;
            document.getElementById('statRunning').textContent = stats.running;
            document.getElementById('statCompleted').textContent = stats.completed;
            document.getElementById('statFailed').textContent = stats.failed;

            // Show stats card if there are jobs
            document.getElementById('statsCard').style.display = stats.total > 0 ? 'block' : 'none';
        }

        function renderJobs() {
            let jobs = allJobs;

            // Apply search filter
            const searchTerm = searchBox.value.toLowerCase();
            if (searchTerm) {
                jobs = jobs.filter(job =>
                    job.client_name.toLowerCase().includes(searchTerm) ||
                    job.job_id.toLowerCase().includes(searchTerm) ||
                    job.current_stage.toLowerCase().includes(searchTerm)
                );
            }

            // Apply status filter
            if (currentFilter !== 'all') {
                jobs = jobs.filter(job => job.status === currentFilter);
            }

            if (jobs.length === 0) {
                if (allJobs.length === 0) {
                    jobsList.innerHTML = '<div class="empty-state"><p>No audits yet. Upload a WordPress backup to get started!</p></div>';
                } else {
                    jobsList.innerHTML = '<div class="empty-state"><p>No jobs match your search/filter criteria.</p></div>';
                }
                return;
            }

            // Show latest jobs first (reverse order)
            jobs = [...jobs].reverse();

            jobsList.innerHTML = jobs.map(job => `
                    <div class="job-item">
                        <div class="job-header">
                            <div class="job-title">📁 ${job.client_name}</div>
                            <div style="display: flex; gap: 10px; align-items: center;">
                                <div class="status-badge status-${job.status}">${job.status.toUpperCase()}</div>
                                ${job.claude_mode ? `<div class="status-badge" style="background: ${job.claude_mode === 'api' ? '#7c3aed' : '#0ea5e9'}; font-size: 0.75rem;">${job.claude_mode === 'api' ? '🔌 API' : '💻 CLI'}</div>` : ''}
                                ${job.status === 'completed' && job.api_cost > 0 ? `<div class="status-badge" style="background: #48c774; color: white; font-size: 0.75rem;">💰 $${job.api_cost.toFixed(2)}</div>` : ''}
                                ${job.status === 'completed' && job.report_path ? `<button class="btn btn-small" onclick="window.location.href='/static/reports.html?job=${job.job_id}'">📊 View Reports</button>` : ''}
                                ${job.status === 'failed' ? `<button class="btn btn-small" onclick="showErrorDetails('${job.job_id}', '${job.client_name}')">📋 Details</button>` : ''}
                                ${job.status === 'failed' && job.progress > 0 ? `<button class="btn btn-small" onclick="resumeAudit('${job.job_id}')">▶️ Resume</button>` : ''}
                                ${job.status === 'running' ? `<button class="btn btn-small btn-danger" onclick="cancelAudit('${job.job_id}')">⏸️ Cancel</button>` : ''}
                                ${job.status === 'cancelled' && job.can_resume ? `<button class="btn btn-small" onclick="resumeAudit('${job.job_id}')">▶️ Resume</button>` : ''}
                                ${job.status !== 'running' && job.status !== 'queued' ? `<button class="btn btn-small btn-danger" onclick="deleteJob('${job.job_id}')">✕</button>` : ''}
                            </div>
                        </div>
                        ${job.current_stage ? `<div style="color:#666;margin-bottom:10px;">🔄 ${job.current_stage}</div>` : ''}
                        <div class="progress-container">
                            <div class="progress-bar" style="width: ${Math.max(5, job.progress)}%">
                                ${job.progress}%
                            </div>
                        </div>
                        ${job.status === 'completed' && job.claude_mode === 'api' && job.api_cost > 0 ? `<div style="color:#666;font-size:0.9rem;margin-top:8px;">💰 API Cost: $${job.api_cost.toFixed(4)} USD</div>` : ''}
                        ${job.logs.length > 0 ? `
                            <div class="logs-container">
                                ${job.logs.slice(-20).map(log => {
                                    let cls = '';
                                    if (log.includes('✓') || log.includes('complete')) cls = 'success';
                                    else if (log.includes('✗') || log.includes('error')) cls = 'error';
                                    return `<div class="log-line ${cls}">${log}</div>`;
                                }).join('')}
                            </div>
                        ` : ''}
                    </div>
                `).join('');
        }

        async function deleteJob(jobId) {
            if (!confirm('Delete this job?')) return;

            try {
                const response = await fetch(`/api/delete-job/${jobId}`);
                if (response.ok) {
                    loadJobs();
                } else {
                    alert('Failed to delete job');
                }
            } catch (error) {
                alert(`Delete failed: ${error.message}`);
            }
        }

        async function clearAllJobs() {
            if (!confirm('Clear all completed and failed jobs?')) return;

            try {
                const response = await fetch('/api/clear-jobs');
                if (response.ok) {
                    loadJobs();
                } else {
                    alert('Failed to clear jobs');
                }
            } catch (error) {
                alert(`Clear failed: ${error.message}`);
            }
        }

        async function cancelAudit(jobId) {
            if (!confirm('Cancel this running audit? Progress will be saved and you can resume later.')) return;

            try {
                const response = await fetch(`/api/cancel/${jobId}`, { method: 'POST' });
                if (response.ok) {
                    loadJobs();
                    alert('✓ Audit cancelled. You can resume it later from the checkpoint.');
                } else {
                    alert('Failed to cancel audit');
                }
            } catch (error) {
                alert(`Cancel failed: ${error.message}`);
            }
        }

        async function resumeAudit(jobId) {
            if (!confirm('Resume this audit from where it was cancelled?')) return;

            try {
                const response = await fetch(`/api/resume/${jobId}`, { method: 'POST' });
                if (response.ok) {
                    loadJobs();
                    alert('✓ Audit resumed!');
                } else {
                    const error = await response.text();
                    alert(`Failed to resume audit: ${error}`);
                }
            } catch (error) {
                alert(`Resume failed: ${error.message}`);
            }
        }

        async function showErrorDetails(jobId, clientName) {
            try {
                const response = await fetch(`/api/status/${jobId}`);
                const job = await response.json();

                // Create a formatted error message
                let errorMessage = `╔═══════════════════════════════════════════════════════╗\\n`;
                errorMessage += `║  Error Details: ${clientName}\\n`;
                errorMessage += `╚═══════════════════════════════════════════════════════╝\\n\\n`;

                if (job.error) {
                    errorMessage += `Error: ${job.error}\\n\\n`;
                }

                errorMessage += `Full Log:\\n`;
                errorMessage += `${'-'.repeat(55)}\\n`;
                errorMessage += job.logs.join('\\n');
                errorMessage += `\\n${'-'.repeat(55)}\\n\\n`;

                errorMessage += `💡 Tip: Copy this entire message and paste it to get help fixing the issue.`;

                // Show in alert (will allow user to copy)
                alert(errorMessage);

                // Also log to console for easier copying
                console.log('=== ERROR DETAILS ===');
                console.log(errorMessage);
                console.log('=== END ERROR DETAILS ===');

            } catch (error) {
                alert(`Failed to load error details: ${error.message}`);
            }
        }

        loadJobs();
        setInterval(loadJobs, 3000);
    </script>
</body>
</html>"""


if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("🔐 WordPress Security Audit System")
    print("=" * 60)
    print("\n✨ Server starting...")

    # Load existing jobs from disk
    load_jobs()
    print(f"✅ Loaded {len(audit_jobs)} existing jobs (counter: {job_id_counter})")

    print(f"📍 Open your browser to: http://localhost:{PORT}")

    if AUTH_TOKEN:
        print(f"\n🔑 API Key (paste this in the browser login):")
        print(f"   {AUTH_TOKEN}")
        print(f"   (stored in config.json — reused across restarts)")

    print("\n💡 Features:")
    print("   • Drag & drop ZIP files")
    print("   • Real-time progress tracking")
    print("   • Live log streaming")
    print("   • No external dependencies!")
    print("   • Auto-cleanup of duplicate uploads")
    print("   • Jobs persist across server restarts!")
    print("   • Connection pooling (prevents ConnectionAbortedError)")
    print("   • API key authentication for all endpoints")
    print("\n🧹 Cleanup:")
    print("   • Old extractions auto-removed before new uploads")
    print("   • To manually clean uploads: delete 'uploads/' folder")
    print("   • To clean extractions: delete 'client-sites/' folder")
    print("   • To clean job history: delete 'jobs.json'")
    print("\n🛑 Press Ctrl+C to stop\n")
    print("=" * 60 + "\n")

    # Use ThreadingHTTPServer for better connection handling
    # This prevents ConnectionAbortedError from aggressive browser polling
    Handler = AuditRequestHandler

    # Configure server with connection reuse and proper timeout
    class RobustHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        """HTTP server with connection pooling and graceful error handling"""

        # Allow socket reuse to prevent "Address already in use" errors
        allow_reuse_address = True
        # Reduce timeout to close idle connections faster
        timeout = 30
        # Allow daemon threads so server can shutdown cleanly
        daemon_threads = True

        def server_bind(self):
            """Override to set SO_REUSEADDR before binding"""
            import socket

            # Set SO_REUSEADDR to allow immediate port reuse
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # On Windows, also set SO_EXCLUSIVEADDRUSE for better security
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                try:
                    self.socket.setsockopt(
                        socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1
                    )
                except (OSError, AttributeError):
                    pass
            super().server_bind()

        def handle_error(self, request, client_address):
            """Override to suppress ConnectionAbortedError logging"""
            import sys

            exc_type, exc_value, exc_traceback = sys.exc_info()

            # Suppress ConnectionAbortedError (harmless browser polling issue)
            if exc_type == ConnectionAbortedError:
                # Silently ignore - browser closed connection before we responded
                return

            # Log other errors normally
            super().handle_error(request, client_address)

    with RobustHTTPServer(("", PORT), Handler) as httpd:
        print(f"✓ Server running on port {PORT} with connection pooling")
        print(f"✓ Connection timeout: {httpd.timeout}s")
        print(f"✓ Socket reuse: {httpd.allow_reuse_address}")
        httpd.serve_forever()
