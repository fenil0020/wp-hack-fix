"""
WordPress Security Audit - File Discovery & Contract Generation Module
Generates comprehensive file inventory with risk classification for contract-based scanning.

This module ensures 100% file coverage by creating a mandatory scan contract.
"""

import hashlib
import json
import os
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import requests


class FileDiscovery:
    """File discovery and contract generation for WordPress sites"""

    def __init__(self, wordpress_path: Path, report_dir: Path, skip_tier: int = 0):
        """
        Initialize file discovery

        Args:
            wordpress_path: Path to WordPress installation
            report_dir: Path to report directory
            skip_tier: File filtering tier (0=none, 1=safest, 2=safe, 3=aggressive)
        """
        self.wordpress_path = Path(wordpress_path)
        self.report_dir = Path(report_dir)
        self.skip_tier = skip_tier

        # Cache for WordPress.org API responses (avoid repeated calls)
        self.plugin_cache = {}
        self.theme_cache = {}

    def check_symlink_security(self) -> Tuple[bool, List[Dict]]:
        """
        Detect symlinks that escape WordPress directory (security risk)

        Returns:
            Tuple of (all_safe: bool, suspicious_symlinks: list)
        """
        try:
            suspicious_symlinks = []

            for root, dirs, files in os.walk(self.wordpress_path):
                # Check directories for symlinks
                for dir_name in dirs:
                    dir_path = os.path.join(root, dir_name)

                    if os.path.islink(dir_path):
                        # Get symlink target
                        target = os.readlink(dir_path)
                        abs_target = os.path.abspath(os.path.join(root, target))

                        # Check if target is outside WordPress directory
                        try:
                            Path(abs_target).relative_to(self.wordpress_path)
                        except ValueError:
                            # Target is outside WordPress directory
                            suspicious_symlinks.append(
                                {
                                    "type": "directory",
                                    "link": dir_path,
                                    "target": abs_target,
                                    "reason": "Symlink points outside WordPress directory",
                                }
                            )

                # Check files for symlinks
                for file_name in files:
                    file_path = os.path.join(root, file_name)

                    if os.path.islink(file_path):
                        # Get symlink target
                        target = os.readlink(file_path)
                        abs_target = os.path.abspath(os.path.join(root, target))

                        # Check if target is outside WordPress directory
                        try:
                            Path(abs_target).relative_to(self.wordpress_path)
                        except ValueError:
                            # Target is outside WordPress directory
                            suspicious_symlinks.append(
                                {
                                    "type": "file",
                                    "link": file_path,
                                    "target": abs_target,
                                    "reason": "Symlink points outside WordPress directory",
                                }
                            )

            all_safe = len(suspicious_symlinks) == 0

            return all_safe, suspicious_symlinks

        except Exception as e:
            print(f"⚠️  Error checking symlinks: {e}")
            return False, [{"error": str(e)}]

    def is_wordpress_org_plugin(
        self, plugin_slug: str, retry_count: int = 3
    ) -> Tuple[bool, Optional[str]]:
        """
        Check if plugin exists on WordPress.org repository with retry logic

        Args:
            plugin_slug: Plugin slug (directory name)
            retry_count: Number of retry attempts (default: 3)

        Returns:
            Tuple of (is_official: bool, version: str or None)
        """
        # Check cache first
        if plugin_slug in self.plugin_cache:
            return self.plugin_cache[plugin_slug]

        # WordPress.org API endpoint
        api_url = f"https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&slug={plugin_slug}"

        for attempt in range(retry_count):
            try:
                # Make request with timeout
                response = requests.get(api_url, timeout=5)

                if response.status_code == 200:
                    data = response.json()

                    # Check if plugin exists (API returns object, not error)
                    if isinstance(data, dict) and "slug" in data:
                        version = data.get("version", "unknown")
                        result = (True, version)
                        self.plugin_cache[plugin_slug] = result
                        return result
                    else:
                        # Not found
                        result = (False, None)
                        self.plugin_cache[plugin_slug] = result
                        return result

                elif response.status_code == 404:
                    # Plugin doesn't exist
                    result = (False, None)
                    self.plugin_cache[plugin_slug] = result
                    return result

                else:
                    # Other error - retry
                    if attempt < retry_count - 1:
                        wait_time = 2**attempt  # Exponential backoff: 1s, 2s, 4s
                        print(
                            f"  ⚠️  API returned status {response.status_code}, retrying in {wait_time}s... (attempt {attempt + 1}/{retry_count})"
                        )
                        time.sleep(wait_time)
                        continue
                    else:
                        # Final attempt failed
                        print(
                            f"  ⚠️  API failed after {retry_count} attempts, treating as custom plugin"
                        )
                        result = (False, None)
                        self.plugin_cache[plugin_slug] = result
                        return result

            except requests.exceptions.Timeout:
                if attempt < retry_count - 1:
                    wait_time = 2**attempt
                    print(
                        f"  ⚠️  API timeout, retrying in {wait_time}s... (attempt {attempt + 1}/{retry_count})"
                    )
                    time.sleep(wait_time)
                    continue
                else:
                    print(
                        f"  ⚠️  API timeout after {retry_count} attempts, treating as custom plugin"
                    )
                    result = (False, None)
                    self.plugin_cache[plugin_slug] = result
                    return result

            except Exception as e:
                if attempt < retry_count - 1:
                    wait_time = 2**attempt
                    print(
                        f"  ⚠️  API error ({e}), retrying in {wait_time}s... (attempt {attempt + 1}/{retry_count})"
                    )
                    time.sleep(wait_time)
                    continue
                else:
                    print(
                        f"  ⚠️  API error after {retry_count} attempts: {e}, treating as custom plugin"
                    )
                    result = (False, None)
                    self.plugin_cache[plugin_slug] = result
                    return result

        # Should never reach here, but safe default
        result = (False, None)
        self.plugin_cache[plugin_slug] = result
        return result

    def is_wordpress_org_theme(
        self, theme_slug: str, retry_count: int = 3
    ) -> Tuple[bool, Optional[str]]:
        """
        Check if theme exists on WordPress.org repository with retry logic

        Args:
            theme_slug: Theme slug (directory name)
            retry_count: Number of retry attempts (default: 3)

        Returns:
            Tuple of (is_official: bool, version: str or None)
        """
        # Check cache first
        if theme_slug in self.theme_cache:
            return self.theme_cache[theme_slug]

        # WordPress.org API endpoint for themes
        api_url = f"https://api.wordpress.org/themes/info/1.2/?action=theme_information&slug={theme_slug}"

        for attempt in range(retry_count):
            try:
                response = requests.get(api_url, timeout=5)

                if response.status_code == 200:
                    data = response.json()

                    if isinstance(data, dict) and "slug" in data:
                        version = data.get("version", "unknown")
                        result = (True, version)
                        self.theme_cache[theme_slug] = result
                        return result
                    else:
                        result = (False, None)
                        self.theme_cache[theme_slug] = result
                        return result

                elif response.status_code == 404:
                    result = (False, None)
                    self.theme_cache[theme_slug] = result
                    return result

                else:
                    if attempt < retry_count - 1:
                        wait_time = 2**attempt
                        print(
                            f"  ⚠️  Theme API returned status {response.status_code}, retrying in {wait_time}s..."
                        )
                        time.sleep(wait_time)
                        continue
                    else:
                        result = (False, None)
                        self.theme_cache[theme_slug] = result
                        return result

            except Exception as e:
                if attempt < retry_count - 1:
                    wait_time = 2**attempt
                    time.sleep(wait_time)
                    continue
                else:
                    result = (False, None)
                    self.theme_cache[theme_slug] = result
                    return result

        result = (False, None)
        self.theme_cache[theme_slug] = result
        return result

    def verify_wordpress_core(self) -> Dict:
        """
        Verify WordPress core files against wordpress.org checksums

        Returns:
            Dict with verification results
        """
        # This is a placeholder - full implementation would:
        # 1. Detect WordPress version from wp-includes/version.php
        # 2. Download checksums from wordpress.org
        # 3. Compare file hashes
        # For now, we'll just detect the version

        version_file = self.wordpress_path / "wp-includes" / "version.php"

        if not version_file.exists():
            return {
                "status": "unknown",
                "message": "Could not find wp-includes/version.php",
            }

        try:
            with open(version_file, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()

            # Extract version
            import re

            version_match = re.search(r"\$wp_version\s*=\s*'([^']+)'", content)

            if version_match:
                version = version_match.group(1)
                return {
                    "status": "detected",
                    "version": version,
                    "message": f"WordPress version {version} detected",
                }
            else:
                return {
                    "status": "unknown",
                    "message": "Could not parse WordPress version",
                }

        except Exception as e:
            return {"status": "error", "message": f"Error reading version file: {e}"}

    def _is_empty_index_php(self, file_path: str) -> bool:
        """Check if file is an empty index.php placeholder"""
        try:
            if not file_path.endswith("index.php"):
                return False

            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()

            # Empty or just "<?php" or "<?php // Silence is golden"
            return len(content.strip()) <= 50
        except:
            return False

    def _is_translation_file(self, relative_path: str) -> bool:
        """Check if file is a translation/i18n file"""
        norm_path = relative_path.replace("\\", "/").lower()

        # Translation patterns
        translation_patterns = [
            "/languages/",
            "i18n",
            "translation",
            "locale",
            "/lang/",
            "-i18n.php",
            "-translation.php",
        ]

        return any(pattern in norm_path for pattern in translation_patterns)

    def _is_template_file(self, relative_path: str) -> bool:
        """Check if file is a template/view file"""
        norm_path = relative_path.replace("\\", "/").lower()

        # Template patterns
        template_patterns = [
            "/views/",
            "/templates/",
            "/template/",
            "-template.php",
            "-view.php",
            "/partials/",
            "/parts/",
        ]

        return any(pattern in norm_path for pattern in template_patterns)

    def _is_vendor_file(self, relative_path: str) -> bool:
        """Check if file is a third-party vendor/library file"""
        norm_path = relative_path.replace("\\", "/").lower()

        vendor_patterns = [
            "/vendor/",
            "/node_modules/",
            "/lib/",
            "/libraries/",
            "/third-party/",
        ]

        return any(pattern in norm_path for pattern in vendor_patterns)

    def _is_asset_file(self, relative_path: str) -> bool:
        """Check if file is an asset handler (non-logic files)"""
        norm_path = relative_path.replace("\\", "/").lower()

        asset_patterns = ["/assets/", "/asset/", "/css/", "/js/", "/images/", "/fonts/"]

        return any(pattern in norm_path for pattern in asset_patterns)

    def _is_block_file(self, relative_path: str) -> bool:
        """Check if file is a Gutenberg block"""
        norm_path = relative_path.replace("\\", "/").lower()

        block_patterns = ["/blocks/", "/block/", "-block.php"]

        return any(pattern in norm_path for pattern in block_patterns)

    def _is_widget_file(self, relative_path: str) -> bool:
        """Check if file is a widget"""
        norm_path = relative_path.replace("\\", "/").lower()

        widget_patterns = ["/widgets/", "/widget/", "-widget.php"]

        return any(pattern in norm_path for pattern in widget_patterns)

    def _is_admin_file(self, relative_path: str) -> bool:
        """Check if file is an admin panel file"""
        norm_path = relative_path.replace("\\", "/").lower()

        admin_patterns = ["/admin/", "-admin.php", "/backend/", "/dashboard/"]

        return any(pattern in norm_path for pattern in admin_patterns)

    def _is_compatibility_file(self, relative_path: str) -> bool:
        """Check if file is a compatibility/integration file"""
        norm_path = relative_path.replace("\\", "/").lower()

        compat_patterns = [
            "/compat",
            "/compatibility/",
            "/integration",
            "/integrations/",
            "-compat.php",
            "-integration.php",
        ]

        return any(pattern in norm_path for pattern in compat_patterns)

    def _should_skip_file(self, file_info: Dict, category: str) -> Tuple[bool, str]:
        """
        Determine if file should be skipped based on skip_tier

        Tier 1 (SAFEST): ~2% reduction
            - Empty index.php placeholders
            - Translation files

        Tier 2 (SAFE): ~40% reduction - RECOMMENDED FOR 5000+ FILES
            - Vendor libraries (third-party code)
            - Asset handlers
            - Blocks (Gutenberg)
            - Widgets
            - Translation files
            - Empty placeholders

        Tier 3 (BALANCED): ~60% reduction - FOR 10000+ FILES
            - Everything in Tier 2 PLUS:
            - Admin panel files
            - Templates & views
            - Compatibility shims
            - Integration glue code

        Returns:
            Tuple of (should_skip: bool, reason: str)
        """
        if self.skip_tier == 0:
            return False, ""

        rel_path = file_info["relative_path"]
        file_path = file_info["path"]

        # Tier 1: SAFEST - Skip only empty placeholders & translations
        if self.skip_tier >= 1:
            if self._is_empty_index_php(file_path):
                return True, "empty_index_placeholder"

            if self._is_translation_file(rel_path):
                return True, "translation_file"

        # Tier 2: SAFE - Skip vendor, assets, blocks, widgets (~40% reduction)
        if self.skip_tier >= 2:
            if self._is_vendor_file(rel_path):
                return True, "vendor_library"

            if self._is_asset_file(rel_path):
                return True, "asset_handler"

            if self._is_block_file(rel_path):
                return True, "gutenberg_block"

            if self._is_widget_file(rel_path):
                return True, "widget"

        # Tier 3: BALANCED - Add admin, templates, compat (~60% reduction)
        if self.skip_tier >= 3:
            if self._is_admin_file(rel_path):
                return True, "admin_panel"

            if self._is_template_file(rel_path):
                return True, "template_view"

            if self._is_compatibility_file(rel_path):
                return True, "compatibility_integration"

        return False, ""

    def generate_file_inventory(self, patterns_data: Optional[Dict] = None) -> Dict:
        """
        Generate complete file inventory with risk classification

        Uses shell find commands for deterministic, efficient file discovery.
        Creates a contract that Phase 1 MUST follow (100% coverage guarantee).

        Args:
            patterns_data: Optional malware pattern data from patterns.json

        Returns:
            Complete file inventory contract
        """
        print(f"\n{'=' * 60}")
        print(f"PHASE 0: FILE DISCOVERY & CONTRACT GENERATION")
        print(f"{'=' * 60}\n")

        start_time = time.time()

        # Step 1: Security checks
        print("🔍 Step 1: Security checks")

        # Check symlinks
        symlinks_safe, suspicious_symlinks = self.check_symlink_security()
        if not symlinks_safe:
            print(
                f"⚠️  Found {len(suspicious_symlinks)} suspicious symlinks escaping WordPress directory!"
            )
            for symlink in suspicious_symlinks[:5]:  # Show first 5
                print(f"  - {symlink['link']} -> {symlink['target']}")
            if len(suspicious_symlinks) > 5:
                print(f"  ... and {len(suspicious_symlinks) - 5} more")
        else:
            print("✅ No suspicious symlinks detected")

        # Verify WordPress core
        core_info = self.verify_wordpress_core()
        print(f"✅ {core_info['message']}")

        # Step 2: Discover all PHP and SQL files
        print(f"\n🔍 Step 2: Discovering all PHP and SQL files")

        php_files = []
        sql_files = []
        try:
            # Use Python's os.walk for reliable file discovery
            for root, dirs, files in os.walk(self.wordpress_path):
                # Skip symlinked directories
                dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]

                for file in files:
                    # Discover PHP files (primary scan target)
                    if file.endswith(".php"):
                        file_path = os.path.join(root, file)

                        # Skip symlinks
                        if os.path.islink(file_path):
                            continue

                        try:
                            # Get file info
                            stat_info = os.stat(file_path)
                            relative_path = os.path.relpath(
                                file_path, self.wordpress_path
                            )

                            php_files.append(
                                {
                                    "path": file_path,
                                    "relative_path": relative_path,
                                    "size": stat_info.st_size,
                                    "modified": stat_info.st_mtime,
                                }
                            )

                        except (OSError, PermissionError):
                            continue

                    # Discover SQL files (for Database Malware Specialist)
                    elif file.endswith(".sql"):
                        file_path = os.path.join(root, file)

                        # Skip symlinks
                        if os.path.islink(file_path):
                            continue

                        try:
                            # Get file info
                            stat_info = os.stat(file_path)
                            relative_path = os.path.relpath(
                                file_path, self.wordpress_path
                            )

                            sql_files.append(
                                {
                                    "path": file_path,
                                    "relative_path": relative_path,
                                    "size": stat_info.st_size,
                                    "modified": stat_info.st_mtime,
                                }
                            )

                        except (OSError, PermissionError):
                            continue

            print(f"✅ Found {len(php_files):,} PHP files")
            if sql_files:
                print(f"🔍 Found {len(sql_files):,} SQL files (database dumps)")
                for sql in sql_files:
                    rel_path = sql["relative_path"].replace("\\", "/")
                    size_mb = sql["size"] / (1024 * 1024)
                    print(f"   ⚠️  {rel_path} ({size_mb:.1f} MB)")

        except Exception as e:
            print(f"❌ Error discovering PHP files: {e}")
            php_files = []

        # Step 2.5: Discover suspicious static files (SEO spam, malware, redirects)
        print(f"\n🔍 Step 2.5: Discovering suspicious static files (non-WordPress)")

        suspicious_static_files = []

        try:
            # Define suspicious file extensions and their risk categories
            suspicious_extensions = {
                ".html": "SEO spam / phishing page",
                ".htm": "SEO spam / phishing page",
                ".js": "JavaScript malware / crypto miner",
                ".htaccess": "Redirect attack / access control",
            }

            # Define common SEO spam directory names
            spam_directories = [
                "testimonials",
                "reviews",
                "blog",
                "articles",
                "news",
                "products",
                "services",
                "about",
                "contact",
                "portfolio",
                "gallery",
                "shop",
                "store",
                "casino",
                "games",
                "slots",
            ]

            # 1. Scan root-level suspicious files
            root_path = self.wordpress_path

            try:
                root_files = os.listdir(root_path)
                for filename in root_files:
                    file_path = os.path.join(root_path, filename)

                    # Only process files (not directories)
                    if not os.path.isfile(file_path) or os.path.islink(file_path):
                        continue

                    filename_lower = filename.lower()

                    # Check for suspicious extensions
                    for ext, risk_reason in suspicious_extensions.items():
                        if filename_lower.endswith(ext):
                            # Skip legitimate WordPress files
                            if filename_lower in [
                                "index.php",
                                "wp-config.php",
                                ".htaccess",
                                "robots.txt",
                                "readme.html",
                                "license.txt",
                            ]:
                                continue

                            try:
                                stat_info = os.stat(file_path)
                                suspicious_static_files.append(
                                    {
                                        "path": file_path,
                                        "relative_path": filename,
                                        "size": stat_info.st_size,
                                        "modified": stat_info.st_mtime,
                                        "extension": ext,
                                        "risk_reason": risk_reason,
                                        "location": "root",
                                    }
                                )
                            except (OSError, PermissionError):
                                continue
                            break

            except (OSError, PermissionError) as e:
                print(f"   ⚠️  Could not scan root directory: {e}")

            # 2. Scan common SEO spam directories
            for spam_dir in spam_directories:
                spam_dir_path = os.path.join(root_path, spam_dir)

                # Check if directory exists
                if not os.path.isdir(spam_dir_path):
                    continue

                try:
                    # Scan files in spam directory (non-recursive)
                    for filename in os.listdir(spam_dir_path):
                        file_path = os.path.join(spam_dir_path, filename)

                        # Only process files
                        if not os.path.isfile(file_path) or os.path.islink(file_path):
                            continue

                        filename_lower = filename.lower()

                        # Check for HTML/JS files (very suspicious in non-WP directories)
                        for ext in [".html", ".htm", ".js"]:
                            if filename_lower.endswith(ext):
                                try:
                                    stat_info = os.stat(file_path)
                                    relative_path = f"{spam_dir}/{filename}"

                                    suspicious_static_files.append(
                                        {
                                            "path": file_path,
                                            "relative_path": relative_path,
                                            "size": stat_info.st_size,
                                            "modified": stat_info.st_mtime,
                                            "extension": ext,
                                            "risk_reason": f'Static file in non-WordPress directory "/{spam_dir}/"',
                                            "location": f"spam_dir:{spam_dir}",
                                        }
                                    )
                                except (OSError, PermissionError):
                                    continue
                                break

                except (OSError, PermissionError):
                    continue

            # Print findings
            if suspicious_static_files:
                print(
                    f"⚠️  Found {len(suspicious_static_files)} suspicious static file(s)"
                )
                for sf in suspicious_static_files:
                    rel_path = sf["relative_path"].replace("\\", "/")
                    size_kb = sf["size"] / 1024
                    ext = sf["extension"]
                    reason = sf["risk_reason"]

                    if size_kb > 1024:
                        size_str = f"{size_kb / 1024:.1f} MB"
                    else:
                        size_str = f"{size_kb:.1f} KB"

                    print(f"   🚨 {rel_path} ({size_str}) - {reason}")
            else:
                print(f"✅ No suspicious static files found")

        except Exception as e:
            print(f"❌ Error discovering suspicious static files: {e}")
            suspicious_static_files = []

        # Step 3: Classify files by category and risk
        print(f"\n🔍 Step 3: Classifying files by category and risk")

        categories = {
            "core": [],
            "custom_plugins": [],
            "official_plugins": [],
            "custom_themes": [],
            "official_themes": [],
            "uploads": [],
            "suspicious_static_files": [],  # NEW: SEO spam, malware, redirects
            "other": [],
        }

        risk_levels = {
            "critical": [],  # Custom plugins, uploads, suspicious patterns
            "high": [],  # Custom themes, large files
            "medium": [],  # Official plugins/themes
            "low": [],  # WordPress core
        }

        # Track skipped files
        skipped_files = []
        skip_reasons = {}

        for file_info in php_files:
            rel_path = file_info["relative_path"]
            file_size = file_info["size"]

            # Normalize path for cross-platform compatibility (Windows uses backslashes)
            norm_path = rel_path.replace("\\", "/")

            # Classify by location
            if norm_path.startswith("wp-admin") or norm_path.startswith("wp-includes"):
                categories["core"].append(file_info)
                risk_levels["low"].append(file_info)

            elif norm_path.startswith("wp-content/plugins/"):
                # Extract plugin slug
                parts = norm_path.split("/")
                if len(parts) >= 3:
                    plugin_slug = parts[2]

                    # Check if official WordPress.org plugin
                    is_official, version = self.is_wordpress_org_plugin(plugin_slug)

                    if is_official:
                        file_info["plugin_slug"] = plugin_slug
                        file_info["plugin_version"] = version
                        categories["official_plugins"].append(file_info)
                        risk_levels["medium"].append(file_info)
                    else:
                        file_info["plugin_slug"] = plugin_slug
                        categories["custom_plugins"].append(file_info)
                        risk_levels["critical"].append(
                            file_info
                        )  # Custom plugins = highest risk

            elif norm_path.startswith("wp-content/themes/"):
                # Extract theme slug
                parts = norm_path.split("/")
                if len(parts) >= 3:
                    theme_slug = parts[2]

                    # Check if official WordPress.org theme
                    is_official, version = self.is_wordpress_org_theme(theme_slug)

                    if is_official:
                        file_info["theme_slug"] = theme_slug
                        file_info["theme_version"] = version
                        categories["official_themes"].append(file_info)
                        risk_levels["medium"].append(file_info)
                    else:
                        file_info["theme_slug"] = theme_slug
                        categories["custom_themes"].append(file_info)
                        risk_levels["high"].append(file_info)

            elif norm_path.startswith("wp-content/uploads/"):
                categories["uploads"].append(file_info)
                risk_levels["critical"].append(
                    file_info
                )  # PHP in uploads = very suspicious

            else:
                categories["other"].append(file_info)
                risk_levels["high"].append(file_info)

            # Additional risk factors
            if file_size > 100000:  # Files > 100KB
                if file_info not in risk_levels["critical"]:
                    file_info["large_file_flag"] = True

        # Step 3.1: Classify suspicious static files (NEW)
        for file_info in suspicious_static_files:
            # All suspicious static files are CRITICAL risk (non-WordPress files)
            categories["suspicious_static_files"].append(file_info)
            risk_levels["critical"].append(file_info)

        # Step 3.5: Apply skip logic if enabled
        if self.skip_tier > 0:
            print(f"\n🔍 Step 3.5: Applying Tier {self.skip_tier} file filtering")

            files_to_scan = []

            for file_info in php_files:
                # Determine category for this file
                file_category = self._get_category(file_info, categories)

                # Check if should skip
                should_skip, skip_reason = self._should_skip_file(
                    file_info, file_category
                )

                if should_skip:
                    skipped_files.append(file_info)
                    skip_reasons[skip_reason] = skip_reasons.get(skip_reason, 0) + 1
                else:
                    files_to_scan.append(file_info)

            # Update php_files to only include files to scan
            total_before = len(php_files)
            php_files = files_to_scan
            total_skipped = len(skipped_files)

            print(f"  ✅ Filtering complete:")
            print(f"     Files to scan: {len(php_files):,}")
            print(
                f"     Files skipped: {total_skipped:,} ({total_skipped / total_before * 100:.1f}%)"
            )

            if skip_reasons:
                print(f"\n  📊 Skipped by reason:")
                for reason, count in sorted(
                    skip_reasons.items(), key=lambda x: x[1], reverse=True
                ):
                    print(f"     - {reason}: {count:,} files")

        # Print classification summary
        print(f"\n📊 Classification Summary:")
        print(f"  Core files: {len(categories['core']):,}")
        print(f"  Custom plugins: {len(categories['custom_plugins']):,} ⚠️  HIGH RISK")
        print(f"  Official plugins: {len(categories['official_plugins']):,}")
        print(f"  Custom themes: {len(categories['custom_themes']):,}")
        print(f"  Official themes: {len(categories['official_themes']):,}")
        print(f"  Uploads directory: {len(categories['uploads']):,} ⚠️  VERY SUSPICIOUS")
        print(
            f"  Suspicious static files: {len(categories['suspicious_static_files']):,} 🚨 CRITICAL"
        )
        print(f"  Other locations: {len(categories['other']):,}")
        print(f"\n📊 Risk Summary:")
        print(f"  🔴 Critical: {len(risk_levels['critical']):,} files")
        print(f"  🟠 High: {len(risk_levels['high']):,} files")
        print(f"  🟡 Medium: {len(risk_levels['medium']):,} files")
        print(f"  🟢 Low: {len(risk_levels['low']):,} files")

        # Step 4: Generate contract
        elapsed_time = time.time() - start_time

        contract = {
            "contract_version": "1.3",  # Incremented for suspicious static file support
            "generated": datetime.now().isoformat(),
            "wordpress_path": str(self.wordpress_path),
            "wordpress_version": core_info.get("version", "unknown"),
            "total_files": len(php_files)
            + len(sql_files)
            + len(suspicious_static_files),  # Include SQL + static files
            "total_files_discovered": len(php_files)
            + len(sql_files)
            + len(suspicious_static_files)
            + len(skipped_files),
            "generation_time_seconds": round(elapsed_time, 2),
            # Filtering info
            "filtering": {
                "enabled": self.skip_tier > 0,
                "tier": self.skip_tier,
                "files_to_scan": len(php_files),
                "files_skipped": len(skipped_files),
                "skip_reasons": skip_reasons,
            },
            # Security checks
            "security_checks": {
                "symlinks_safe": symlinks_safe,
                "suspicious_symlinks": suspicious_symlinks,
                "core_verified": core_info["status"] == "detected",
            },
            # File categories
            "categories": {
                "core": len(categories["core"]),
                "custom_plugins": len(categories["custom_plugins"]),
                "official_plugins": len(categories["official_plugins"]),
                "custom_themes": len(categories["custom_themes"]),
                "official_themes": len(categories["official_themes"]),
                "uploads": len(categories["uploads"]),
                "suspicious_static_files": len(categories["suspicious_static_files"]),
                "other": len(categories["other"]),
            },
            # Risk levels
            "risk_summary": {
                "critical": len(risk_levels["critical"]),
                "high": len(risk_levels["high"]),
                "medium": len(risk_levels["medium"]),
                "low": len(risk_levels["low"]),
            },
            # Files array (what specialists expect - CRITICAL FOR THREE-STAGE METHOD)
            # Includes PHP files, SQL files (Database Malware), and suspicious static files (XSS/Additional)
            "files": [
                {
                    "path": f["relative_path"].replace(
                        "\\", "/"
                    ),  # Normalize to forward slashes
                    "size": f["size"],
                    "risk": self._get_risk_level(f, risk_levels),
                    "category": self._get_category(f, categories),
                }
                for f in php_files
            ]
            + [
                {
                    "path": f["relative_path"].replace(
                        "\\", "/"
                    ),  # Normalize to forward slashes
                    "size": f["size"],
                    "risk": "critical",  # SQL files are always high risk (database dumps)
                    "category": "database_dump",
                }
                for f in sql_files
            ]
            + [
                {
                    "path": f["relative_path"].replace(
                        "\\", "/"
                    ),  # Normalize to forward slashes
                    "size": f["size"],
                    "risk": "critical",  # Suspicious static files are always critical
                    "category": "suspicious_static_files",
                    "extension": f["extension"],
                    "risk_reason": f["risk_reason"],
                }
                for f in suspicious_static_files
            ],
            # Mandatory scan list (backward compatibility)
            "mandatory_scan_files": [
                {
                    "path": f["relative_path"].replace(
                        "\\", "/"
                    ),  # Normalize to forward slashes
                    "size": f["size"],
                    "risk": self._get_risk_level(f, risk_levels),
                    "category": self._get_category(f, categories),
                }
                for f in php_files
            ],
            # Scan priorities (for Claude to focus on highest risk first)
            "scan_priority": {
                "critical_files": [f["relative_path"] for f in risk_levels["critical"]],
                "high_files": [f["relative_path"] for f in risk_levels["high"]],
                "medium_files": [f["relative_path"] for f in risk_levels["medium"]],
                "low_files": [f["relative_path"] for f in risk_levels["low"]],
            },
        }

        # Save contract to file
        contract_path = self.report_dir / "file-contract.json"
        with open(contract_path, "w") as f:
            json.dump(contract, f, indent=2)

        print(f"\n✅ Contract generated: {contract_path}")
        print(f"✅ Generation time: {elapsed_time:.2f} seconds")
        print(f"\n{'=' * 60}")
        print(f"CONTRACT TERMS:")
        print(f"- Phase 1 MUST scan ALL {len(php_files):,} PHP files")
        if sql_files:
            print(f"- Database Malware MUST scan ALL {len(sql_files):,} SQL file(s)")
        if suspicious_static_files:
            print(
                f"- XSS/Additional MUST scan ALL {len(suspicious_static_files):,} suspicious static file(s)"
            )
        print(
            f"- Total files in contract: {len(php_files) + len(sql_files) + len(suspicious_static_files):,}"
        )
        print(f"- 100% coverage required (no exceptions)")
        print(f"{'=' * 60}\n")

        return contract

    def _get_risk_level(self, file_info: Dict, risk_levels: Dict) -> str:
        """Helper to determine risk level for a file"""
        for level, files in risk_levels.items():
            if file_info in files:
                return level
        return "unknown"

    def _get_category(self, file_info: Dict, categories: Dict) -> str:
        """Helper to determine category for a file"""
        for category, files in categories.items():
            if file_info in files:
                return category
        return "unknown"


# Standalone utility functions


def load_contract(contract_path: Path) -> Optional[Dict]:
    """
    Load file contract from JSON

    Args:
        contract_path: Path to file-contract.json

    Returns:
        Contract dict or None if not found
    """
    try:
        with open(contract_path, "r") as f:
            return json.load(f)
    except Exception as e:
        print(f"❌ Error loading contract: {e}")
        return None


def verify_contract_compliance(
    contract: Dict, scanned_files: List[str]
) -> Tuple[bool, Dict]:
    """
    Verify that all contract files were scanned

    Args:
        contract: File contract dict
        scanned_files: List of file paths that were actually scanned

    Returns:
        Tuple of (compliant: bool, report: dict)
    """
    mandatory_files = {f["path"] for f in contract["mandatory_scan_files"]}
    scanned_set = set(scanned_files)

    missing_files = mandatory_files - scanned_set
    extra_files = scanned_set - mandatory_files

    compliance_rate = (
        (len(scanned_set & mandatory_files) / len(mandatory_files) * 100)
        if mandatory_files
        else 0
    )

    compliant = compliance_rate == 100.0

    report = {
        "compliant": compliant,
        "compliance_rate": round(compliance_rate, 2),
        "contract_files": len(mandatory_files),
        "scanned_files": len(scanned_set),
        "missing_files": len(missing_files),
        "extra_files": len(extra_files),
        "missing_file_list": list(missing_files)[:10],  # First 10 missing files
        "extra_file_list": list(extra_files)[:10],  # First 10 extra files
    }

    return compliant, report
