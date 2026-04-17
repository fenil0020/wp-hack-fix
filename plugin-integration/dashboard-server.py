#!/usr/bin/env python3
"""
Security Scanner Dashboard Server
==================================
Manages WordPress sites and triggers scans via plugin API.

Architecture:
- Runs on port 5002 (separate from production server on port 5000)
- Stores sites in JSON database (sites.json)
- Imports existing audit_orchestrator for scan logic
- Communicates with WordPress sites via REST API (reverse flow)

Flow:
1. Dashboard sends request to WordPress REST endpoint
2. WordPress plugin creates ZIP and returns it
3. Dashboard saves ZIP and calls run_audit()
4. Results available on production server (port 5000)
"""

import json
import os
import sys
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path

import requests
from flask import Flask, jsonify, render_template, request, send_file
from flask_cors import CORS

# Add parent directory to path to import existing scan logic
sys.path.append("..")

try:
    from audit_orchestrator import AuditOrchestrator

    print("✅ Successfully imported AuditOrchestrator from production code")
except ImportError as e:
    print(f"❌ ERROR: Could not import audit_orchestrator: {e}")
    print("   Make sure you're running this from plugin-integration/ folder")
    sys.exit(1)

app = Flask(__name__)
CORS(app)  # Enable CORS for all routes

# Configuration
app.config["UPLOAD_FOLDER"] = "../uploads"
app.config["REPORTS_FOLDER"] = "../security-audit-reports"

# Database file (simple JSON for now, can be upgraded to SQLite/Postgres later)
SITES_DB_FILE = "sites.json"

# Progress tracking for scans (in-memory, cleared on restart)
scan_progress = {}

# Log tracking for scans (stores terminal output)
scan_logs = {}

# ============================================================================
# DATABASE FUNCTIONS
# ============================================================================


def load_sites():
    """Load sites from JSON database"""
    if os.path.exists(SITES_DB_FILE):
        try:
            with open(SITES_DB_FILE, "r") as f:
                return json.load(f)
        except json.JSONDecodeError:
            print("⚠️  Warning: sites.json is corrupted, starting fresh")
            return []
    return []


def save_sites(sites):
    """Save sites to JSON database"""
    with open(SITES_DB_FILE, "w") as f:
        json.dump(sites, f, indent=2)


def add_site(site_url, api_key):
    """Add new site to database"""
    sites = load_sites()

    # Check if site already exists
    for site in sites:
        if site["site_url"] == site_url:
            return {"error": "Site already exists in database"}, 400

    # Create new site
    new_site = {
        "id": str(uuid.uuid4()),
        "site_url": site_url.rstrip("/"),
        "api_key": api_key,
        "status": "pending",
        "created_at": datetime.now().isoformat(),
        "last_scan": None,
        "last_scan_time": None,
        "scan_count": 0,
        "last_job_id": None,
    }

    sites.append(new_site)
    save_sites(sites)

    return new_site, 200


def get_site(site_id):
    """Get site by ID"""
    sites = load_sites()
    for site in sites:
        if site["id"] == site_id:
            return site
    return None


def update_site(site_id, updates):
    """Update site fields"""
    sites = load_sites()
    for i, site in enumerate(sites):
        if site["id"] == site_id:
            sites[i].update(updates)
            save_sites(sites)
            return sites[i]
    return None


def delete_site(site_id):
    """Remove site from database"""
    sites = load_sites()
    sites = [s for s in sites if s["id"] != site_id]
    save_sites(sites)
    return True


# ============================================================================
# API ROUTES
# ============================================================================


@app.route("/")
def index():
    """Dashboard homepage"""
    return render_template("dashboard.html")


@app.route("/api/sites", methods=["GET"])
def list_sites():
    """Get all registered sites"""
    sites = load_sites()
    return jsonify({"sites": sites, "count": len(sites)})


@app.route("/api/sites/add", methods=["POST"])
def api_add_site():
    """
    Add new WordPress site to dashboard

    Request body:
        {
            "site_url": "https://example.com",
            "api_key": "sk_live_..."
        }

    Returns:
        Success: Site object with connection details
        Error: Error message with details
    """
    data = request.json
    site_url = data.get("site_url", "").strip()
    api_key = data.get("api_key", "").strip()

    # Validation
    if not site_url or not api_key:
        return jsonify({"error": "site_url and api_key are required"}), 400

    if not api_key.startswith("sk_live_"):
        return jsonify(
            {"error": "Invalid API key format (should start with sk_live_)"}
        ), 400

    # Verify connection to WordPress
    print(f"\n{'=' * 60}")
    print(f"🔗 Verifying connection to: {site_url}")
    print(f"{'=' * 60}\n")

    try:
        # Test connection with info endpoint
        response = requests.get(
            f"{site_url}/wp-json/security-scanner/v1/info",
            headers={"X-API-Key": api_key},
            timeout=10,
        )

        if response.status_code == 404:
            return jsonify(
                {
                    "error": "Plugin not found on WordPress site",
                    "details": "Please install and activate the Security Scanner Connector plugin",
                }
            ), 400

        if response.status_code == 401:
            return jsonify(
                {
                    "error": "Invalid API key",
                    "details": "The provided API key does not match the key on WordPress",
                }
            ), 400

        if response.status_code == 403:
            return jsonify(
                {"error": "Access denied", "details": "Invalid API key provided"}
            ), 400

        if response.status_code != 200:
            return jsonify(
                {
                    "error": f"WordPress returned error (HTTP {response.status_code})",
                    "details": response.text[:200],
                }
            ), 400

        # Parse site info
        site_info = response.json()

        print(f"✅ Connection successful!")
        print(f"   Site: {site_info.get('site_name', 'Unknown')}")
        print(f"   WordPress: {site_info.get('wp_version')}")
        print(f"   PHP: {site_info.get('php_version')}")
        print(f"   Plugin: v{site_info.get('plugin_version')}")
        print(f"   ZIP Support: {'✅' if site_info.get('can_create_zip') else '❌'}\n")

        # Check requirements
        if not site_info.get("can_create_zip"):
            return jsonify(
                {
                    "error": "ZIP support not available",
                    "details": "WordPress site cannot create ZIP files (ZipArchive class missing)",
                }
            ), 400

        if not site_info.get("temp_dir_writable"):
            return jsonify(
                {
                    "error": "Temporary directory not writable",
                    "details": "WordPress cannot write to temporary directory",
                }
            ), 400

    except requests.exceptions.Timeout:
        return jsonify(
            {
                "error": "Connection timeout",
                "details": "Site did not respond within 10 seconds. Check URL and try again.",
            }
        ), 400
    except requests.exceptions.ConnectionError:
        return jsonify(
            {
                "error": "Cannot connect to site",
                "details": "Check that URL is correct and site is accessible",
            }
        ), 400
    except requests.exceptions.RequestException as e:
        return jsonify({"error": "Connection failed", "details": str(e)}), 400
    except Exception as e:
        return jsonify({"error": "Unexpected error", "details": str(e)}), 500

    # Add site to database
    new_site, status_code = add_site(site_url, api_key)

    if status_code == 200:
        # Update with WordPress info
        update_site(
            new_site["id"],
            {
                "status": "connected",
                "site_name": site_info.get("site_name", "Unknown"),
                "wp_version": site_info.get("wp_version"),
                "php_version": site_info.get("php_version"),
                "plugin_version": site_info.get("plugin_version"),
            },
        )

        print(f"✅ Site added to dashboard: {new_site['id']}\n")

    return jsonify(new_site), status_code


def log_scan(site_id, message):
    """Add a log message to the scan logs"""
    if site_id not in scan_logs:
        scan_logs[site_id] = []

    timestamp = datetime.now().strftime("%H:%M:%S")
    log_entry = f"[{timestamp}] {message}"
    scan_logs[site_id].append(log_entry)
    print(message)  # Also print to console


def run_scan_background(site_id, site_url, api_key, site_name):
    """
    Background function that performs the actual scan.
    This runs in a separate thread so it doesn't block the Flask server.
    """
    try:
        # Initialize logs for this scan
        scan_logs[site_id] = []

        log_scan(site_id, f"\n{'=' * 70}")
        log_scan(site_id, f"🔍 BACKGROUND SCAN STARTED")
        log_scan(site_id, f"{'=' * 70}")
        log_scan(site_id, f"Site: {site_url}")
        log_scan(site_id, f"ID: {site_id}")
        log_scan(site_id, f"{'=' * 70}\n")

        # Request ZIP file from WordPress
        log_scan(site_id, "📡 Requesting files from WordPress plugin...")

        response = requests.post(
            f"{site_url}/wp-json/security-scanner/v1/scan",
            headers={"X-API-Key": api_key},
            stream=True,  # Stream large files
            timeout=600,  # 10 minute timeout for large sites
        )

        if response.status_code != 200:
            update_site(site_id, {"status": "error"})
            return jsonify(
                {
                    "error": f"WordPress returned error (HTTP {response.status_code})",
                    "details": response.text[:200],
                }
            ), 500

        # Get file metadata from response headers
        file_count = response.headers.get("X-File-Count", "unknown")
        file_size = response.headers.get("X-File-Size", "unknown")
        skipped_count = response.headers.get("X-Skipped-Count", "0")

        print(f"✅ WordPress responded:")
        print(f"   Files: {file_count}")
        print(
            f"   Size: {file_size} bytes ({int(file_size) / 1024 / 1024:.1f} MB)"
            if file_size != "unknown"
            else f"   Size: {file_size}"
        )
        print(f"   Skipped: {skipped_count} (cache/temp files)")

        # Save ZIP file
        timestamp = int(time.time())
        zip_filename = f"{site_id}-{timestamp}.zip"
        zip_path = os.path.join(app.config["UPLOAD_FOLDER"], zip_filename)

        # Ensure upload folder exists
        os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

        print(f"\n📥 Downloading ZIP...")
        print(f"   Saving to: {zip_path}")

        # Initialize progress tracking
        total_size = int(file_size) if file_size != "unknown" else 0
        scan_progress[site_id] = {
            "stage": "downloading",
            "progress": 0,
            "message": "Downloading files from WordPress...",
            "bytes_downloaded": 0,
            "total_bytes": total_size,
        }

        # Stream ZIP to disk (don't load entire file in memory)
        bytes_downloaded = 0
        with open(zip_path, "wb") as f:
            for chunk in response.iter_content(chunk_size=8192):
                f.write(chunk)
                bytes_downloaded += len(chunk)

                # Update progress
                if total_size > 0:
                    progress_pct = int((bytes_downloaded / total_size) * 100)
                    scan_progress[site_id].update(
                        {
                            "progress": progress_pct,
                            "bytes_downloaded": bytes_downloaded,
                            "message": f"Downloaded {bytes_downloaded / 1024 / 1024:.1f} MB / {total_size / 1024 / 1024:.1f} MB",
                        }
                    )

                # Show progress every 10MB
                if bytes_downloaded % (10 * 1024 * 1024) == 0:
                    print(f"   Downloaded: {bytes_downloaded / 1024 / 1024:.1f} MB...")

        actual_size = os.path.getsize(zip_path)
        print(f"✅ Download complete: {actual_size / 1024 / 1024:.1f} MB")

        # Update progress
        scan_progress[site_id] = {
            "stage": "extracting",
            "progress": 100,
            "message": f"Downloaded {actual_size / 1024 / 1024:.1f} MB - Extracting...",
        }

        # Start security scan (reuse existing production scan logic)
        print(f"\n🔍 Starting security analysis...")
        print(f"   Using production scan engine (audit_orchestrator)")

        # Extract ZIP to temporary directory
        import shutil
        import tempfile
        import zipfile

        temp_extract_dir = tempfile.mkdtemp(prefix="wp-scan-")
        print(f"   Extracting to: {temp_extract_dir}")

        scan_progress[site_id] = {
            "stage": "extracting",
            "progress": 0,
            "message": "Starting extraction...",
        }

        # Extract with progress tracking
        with zipfile.ZipFile(zip_path, "r") as zip_ref:
            members = zip_ref.namelist()
            total_files = len(members)

            for i, member in enumerate(members):
                zip_ref.extract(member, temp_extract_dir)

                # Update progress every 100 files
                if i % 100 == 0 or i == total_files - 1:
                    progress_pct = int((i + 1) / total_files * 100)
                    scan_progress[site_id] = {
                        "stage": "extracting",
                        "progress": progress_pct,
                        "message": f"Extracted {i + 1:,} / {total_files:,} files",
                    }
                    if i % 1000 == 0:
                        print(
                            f"   Extracted {i + 1:,} / {total_files:,} files ({progress_pct}%)"
                        )

        print(f"✅ Extracted successfully - {total_files:,} files")

        # Run audit - THIS IS YOUR EXISTING PRODUCTION SCAN LOGIC
        print(f"\n🔍 Initializing AuditOrchestrator...")
        scan_start_time = datetime.now()

        scan_progress[site_id] = {
            "stage": "scanning",
            "progress": 0,
            "message": "Initializing security scanner...",
        }

        orchestrator = AuditOrchestrator(
            wordpress_path=temp_extract_dir, client_name=site_name
        )

        print(f"🚀 Starting triple-scan audit...")

        # Progress callback that updates both console and progress tracker
        def progress_callback(stage, progress_pct, message):
            print(f"   [{progress_pct}%] {stage}: {message}")
            scan_progress[site_id] = {
                "stage": "scanning",
                "progress": progress_pct,
                "message": f"{stage}: {message}",
                "scan_stage": stage,
            }

        # Run the scan
        results = orchestrator.run_triple_scan_audit(
            progress_callback=progress_callback,
            cancellation_check=lambda: False,  # No cancellation for now
        )

        scan_duration = (datetime.now() - scan_start_time).total_seconds()

        # Clean up temp directory
        shutil.rmtree(temp_extract_dir, ignore_errors=True)

        # Get job ID from results
        job_id = (
            results.get("reports_dir", "unknown").split("/")[-1]
            if results.get("success")
            else "failed"
        )

        # Get current scan count
        current_site = get_site(site_id)
        scan_count = current_site.get("scan_count", 0) if current_site else 0

        # Update site status
        update_site(
            site_id,
            {
                "status": "completed",
                "last_scan": datetime.now().isoformat(),
                "last_scan_time": f"{scan_duration:.1f}s",
                "scan_count": scan_count + 1,
                "last_job_id": job_id,
            },
        )

        print(f"\n{'=' * 70}")
        print(f"✅ SCAN COMPLETED SUCCESSFULLY!")
        print(f"{'=' * 70}")
        print(f"Job ID: {job_id}")
        print(f"Duration: {scan_duration:.1f} seconds")
        print(f"View results: http://localhost:5000")
        print(f"{'=' * 70}\n")

        # Update final progress
        scan_progress[site_id] = {
            "stage": "completed",
            "progress": 100,
            "message": f"Scan completed in {scan_duration:.1f}s",
            "job_id": job_id,
            "duration": scan_duration,
        }

    except requests.exceptions.Timeout:
        update_site(site_id, {"status": "error"})
        scan_progress[site_id] = {
            "stage": "error",
            "progress": 0,
            "message": "Request timed out",
        }
        print("❌ ERROR: Request timed out")
    except requests.exceptions.ConnectionError:
        update_site(site_id, {"status": "error"})
        scan_progress[site_id] = {
            "stage": "error",
            "progress": 0,
            "message": "Cannot connect to WordPress site",
        }
        print("❌ ERROR: Cannot connect to WordPress site")
    except Exception as e:
        update_site(site_id, {"status": "error"})
        scan_progress[site_id] = {
            "stage": "error",
            "progress": 0,
            "message": f"Scan failed: {str(e)}",
        }
        print(f"❌ ERROR: {str(e)}")
        import traceback

        traceback.print_exc()


@app.route("/api/sites/<site_id>/scan", methods=["POST"])
def trigger_scan(site_id):
    """
    Trigger security scan for a WordPress site (runs in background)
    Returns immediately while scan continues in background thread.
    """
    site = get_site(site_id)

    if not site:
        return jsonify({"error": "Site not found"}), 404

    if site["status"] == "scanning":
        return jsonify({"error": "Scan already in progress for this site"}), 400

    # Update site status immediately
    update_site(site_id, {"status": "scanning"})

    # Extract site name from URL for job naming
    site_name = (
        site["site_url"]
        .replace("https://", "")
        .replace("http://", "")
        .replace("/", "-")
        .replace(":", "-")
    )

    # Start scan in background thread
    scan_thread = threading.Thread(
        target=run_scan_background,
        args=(site_id, site["site_url"], site["api_key"], site_name),
        daemon=True,
    )
    scan_thread.start()

    print(f"✅ Scan started in background thread for {site['site_url']}")

    return jsonify(
        {
            "success": True,
            "message": "Scan started in background. Page will auto-refresh to show progress.",
            "site_id": site_id,
        }
    ), 200


@app.route("/api/sites/<site_id>/progress", methods=["GET"])
def get_scan_progress(site_id):
    """
    Get real-time progress of a running scan
    """
    if site_id in scan_progress:
        return jsonify({"success": True, "progress": scan_progress[site_id]}), 200
    else:
        return jsonify(
            {"success": False, "message": "No active scan for this site"}
        ), 404


@app.route("/api/sites/<site_id>", methods=["DELETE"])
def api_delete_site(site_id):
    """Remove site from dashboard"""
    site = get_site(site_id)

    if not site:
        return jsonify({"error": "Site not found"}), 404

    delete_site(site_id)
    print(f"🗑️  Deleted site: {site['site_url']}")

    return jsonify({"success": True, "message": "Site removed from dashboard"})


@app.route("/health", methods=["GET"])
def health():
    """Health check endpoint"""
    return jsonify(
        {
            "status": "healthy",
            "server": "Dashboard Server",
            "port": 5002,
            "sites_count": len(load_sites()),
            "can_import_audit": True,  # We successfully imported audit_orchestrator
            "timestamp": datetime.now().isoformat(),
        }
    )


# ============================================================================
# MAIN
# ============================================================================

if __name__ == "__main__":
    print("\n" + "=" * 70)
    print("🔒 SECURITY SCANNER DASHBOARD SERVER")
    print("=" * 70)
    print("Dashboard URL: http://localhost:5002")
    print("Production Scanner: http://localhost:5000 (still running independently)")
    print("")
    print("📁 Sites database: sites.json")
    print("📦 Upload folder: ../uploads (shared with production)")
    print("📊 Reports folder: ../security-audit-reports (shared with production)")
    print("")
    print("✅ Ready to manage WordPress sites!")
    print("=" * 70 + "\n")

    # Initialize sites database if it doesn't exist
    if not os.path.exists(SITES_DB_FILE):
        with open(SITES_DB_FILE, "w") as f:
            json.dump([], f)
        print("✅ Created sites.json database\n")

    app.run(debug=True, port=5002, host="0.0.0.0")
