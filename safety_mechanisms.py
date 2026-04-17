"""
WordPress Security Audit - Safety Mechanisms Module
Provides backup, quarantine, rollback, and verification capabilities.

All safety features include comprehensive error handling and verification.
"""

import os
import shutil
import tarfile
import tempfile
import hashlib
import json
from pathlib import Path
from datetime import datetime
from typing import Dict, Tuple, Optional, List


class SafetyMechanisms:
    """Safety mechanisms for WordPress security operations"""

    def __init__(self, wordpress_path: Path, report_dir: Path):
        """
        Initialize safety mechanisms

        Args:
            wordpress_path: Path to WordPress installation
            report_dir: Path to report directory for backups
        """
        self.wordpress_path = Path(wordpress_path)
        self.report_dir = Path(report_dir)
        self.backup_dir = self.report_dir / 'backups'
        self.quarantine_dir = self.report_dir / 'quarantine'

        # Create directories if they don't exist
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)

    def check_disk_space(self, required_multiplier: float = 2.5) -> Tuple[bool, str]:
        """
        Check if there's enough disk space for backup operations

        Args:
            required_multiplier: How much space needed (2.5x = backup + temp extraction + buffer)

        Returns:
            Tuple of (success: bool, message: str)
        """
        try:
            # Calculate WordPress directory size
            wordpress_size = 0
            file_count = 0

            for root, dirs, files in os.walk(self.wordpress_path):
                for file in files:
                    file_path = os.path.join(root, file)
                    try:
                        # Skip symlinks
                        if os.path.islink(file_path):
                            continue
                        wordpress_size += os.path.getsize(file_path)
                        file_count += 1
                    except (OSError, PermissionError):
                        # Skip files we can't read
                        continue

            # Get available disk space on report directory's drive
            stat = shutil.disk_usage(self.report_dir)
            available_space = stat.free

            # Required space: wordpress_size * multiplier
            required_space = wordpress_size * required_multiplier

            wordpress_size_mb = wordpress_size / (1024 * 1024)
            required_space_mb = required_space / (1024 * 1024)
            available_space_mb = available_space / (1024 * 1024)

            if available_space < required_space:
                return False, (
                    f"❌ Insufficient disk space:\n"
                    f"  WordPress size: {wordpress_size_mb:.1f} MB ({file_count:,} files)\n"
                    f"  Required space: {required_space_mb:.1f} MB ({required_multiplier}x for backup + extraction + buffer)\n"
                    f"  Available space: {available_space_mb:.1f} MB\n"
                    f"  Shortfall: {(required_space - available_space) / (1024 * 1024):.1f} MB\n\n"
                    f"Please free up disk space before continuing."
                )

            return True, (
                f"✅ Sufficient disk space available:\n"
                f"  WordPress size: {wordpress_size_mb:.1f} MB ({file_count:,} files)\n"
                f"  Required space: {required_space_mb:.1f} MB\n"
                f"  Available space: {available_space_mb:.1f} MB\n"
                f"  Buffer: {(available_space - required_space) / (1024 * 1024):.1f} MB"
            )

        except Exception as e:
            return False, f"❌ Error checking disk space: {e}"

    def check_file_ownership(self) -> Tuple[bool, str, Dict]:
        """
        Check file ownership patterns to detect compromised sites
        Multiple owners could indicate unauthorized file modifications

        Returns:
            Tuple of (is_suspicious: bool, message: str, ownership_data: dict)
        """
        try:
            ownership_map = {}  # owner -> list of files
            file_count = 0
            symlink_count = 0

            for root, dirs, files in os.walk(self.wordpress_path):
                for file in files:
                    file_path = os.path.join(root, file)

                    try:
                        # Check if symlink
                        if os.path.islink(file_path):
                            symlink_count += 1
                            continue

                        # Get file ownership
                        stat_info = os.stat(file_path)
                        owner_id = stat_info.st_uid

                        if owner_id not in ownership_map:
                            ownership_map[owner_id] = []

                        ownership_map[owner_id].append(file_path)
                        file_count += 1

                    except (OSError, PermissionError):
                        # Skip files we can't read
                        continue

            owner_count = len(ownership_map)

            # Prepare ownership data
            ownership_data = {
                'total_files': file_count,
                'symlinks_skipped': symlink_count,
                'owner_count': owner_count,
                'owners': {}
            }

            for owner_id, file_list in ownership_map.items():
                ownership_data['owners'][str(owner_id)] = {
                    'file_count': len(file_list),
                    'percentage': (len(file_list) / file_count * 100) if file_count > 0 else 0,
                    'sample_files': file_list[:5]  # First 5 files as sample
                }

            # Multiple owners is suspicious
            if owner_count > 1:
                message = (
                    f"⚠️  SUSPICIOUS: Multiple file owners detected!\n"
                    f"  Total files: {file_count:,}\n"
                    f"  Unique owners: {owner_count}\n\n"
                    f"  This could indicate:\n"
                    f"  - Site compromise (attacker uploaded files)\n"
                    f"  - Multiple admin users with different permissions\n"
                    f"  - Manual file uploads via FTP with different accounts\n\n"
                )

                for owner_id, data in ownership_data['owners'].items():
                    message += f"  Owner {owner_id}: {data['file_count']:,} files ({data['percentage']:.1f}%)\n"

                message += "\n⚠️  Recommend investigating ownership patterns before trusting this site."

                return True, message, ownership_data
            else:
                message = (
                    f"✅ Consistent file ownership:\n"
                    f"  Total files: {file_count:,}\n"
                    f"  Owner: {list(ownership_map.keys())[0] if ownership_map else 'N/A'}\n"
                    f"  All files owned by same user (expected pattern)"
                )

                return False, message, ownership_data

        except Exception as e:
            return False, f"❌ Error checking file ownership: {e}", {}

    def create_complete_backup(self) -> Tuple[bool, str, Optional[Dict]]:
        """
        Create complete verified backup of WordPress installation

        Steps:
        1. Check disk space
        2. Create tar.gz backup (excluding symlinks)
        3. Test extraction to temp directory
        4. Verify file count (backup >= 99% of original)
        5. Calculate SHA256 checksum
        6. Save backup metadata

        Returns:
            Tuple of (success: bool, message: str, backup_info: dict or None)
        """
        try:
            # Step 1: Check disk space
            space_ok, space_msg = self.check_disk_space()
            print(space_msg)

            if not space_ok:
                return False, space_msg, None

            # Step 2: Create backup
            timestamp = datetime.now().strftime('%Y%m%d-%H%M%S')
            backup_filename = f"wordpress-backup-{timestamp}.tar.gz"
            backup_path = self.backup_dir / backup_filename

            print(f"\n📦 Creating backup: {backup_filename}")

            original_file_count = 0
            symlinks_skipped = 0

            def tar_filter(tarinfo):
                """Filter function to exclude symlinks"""
                nonlocal symlinks_skipped
                if tarinfo.issym() or tarinfo.islnk():
                    symlinks_skipped += 1
                    return None
                return tarinfo

            # Create tar.gz
            with tarfile.open(backup_path, 'w:gz') as tar:
                # Add all files except symlinks
                for root, dirs, files in os.walk(self.wordpress_path):
                    for file in files:
                        file_path = os.path.join(root, file)

                        try:
                            # Skip symlinks (double check)
                            if os.path.islink(file_path):
                                symlinks_skipped += 1
                                continue

                            # Add to tar
                            arcname = os.path.relpath(file_path, self.wordpress_path)
                            tar.add(file_path, arcname=arcname, filter=tar_filter)
                            original_file_count += 1

                            if original_file_count % 500 == 0:
                                print(f"  Added {original_file_count:,} files...")

                        except (OSError, PermissionError) as e:
                            print(f"  ⚠️  Skipped {file_path}: {e}")
                            continue

            backup_size = backup_path.stat().st_size
            print(f"✅ Backup created: {backup_size / (1024*1024):.1f} MB ({original_file_count:,} files)")
            if symlinks_skipped > 0:
                print(f"   Skipped {symlinks_skipped} symlinks (security measure)")

            # Step 3: Test extraction
            print(f"\n🔍 Verifying backup integrity (test extraction)...")

            with tempfile.TemporaryDirectory() as temp_dir:
                extracted_file_count = 0

                try:
                    with tarfile.open(backup_path, 'r:gz') as tar:
                        tar.extractall(temp_dir, filter='data')

                        # Count extracted files
                        for root, dirs, files in os.walk(temp_dir):
                            extracted_file_count += len(files)

                    print(f"✅ Extraction successful: {extracted_file_count:,} files extracted")

                except Exception as e:
                    backup_path.unlink()  # Delete bad backup
                    return False, f"❌ Backup verification failed (extraction error): {e}", None

            # Step 4: Verify file count
            recovery_rate = (extracted_file_count / original_file_count * 100) if original_file_count > 0 else 0

            if recovery_rate < 99.0:
                backup_path.unlink()  # Delete incomplete backup
                return False, (
                    f"❌ Backup verification failed (incomplete backup):\n"
                    f"  Original files: {original_file_count:,}\n"
                    f"  Extracted files: {extracted_file_count:,}\n"
                    f"  Recovery rate: {recovery_rate:.2f}% (minimum: 99.0%)\n"
                    f"  Missing files: {original_file_count - extracted_file_count:,}"
                ), None

            print(f"✅ File count verification: {recovery_rate:.2f}% recovery rate")

            # Step 5: Calculate SHA256 checksum
            print(f"\n🔐 Calculating SHA256 checksum...")

            sha256_hash = hashlib.sha256()
            with open(backup_path, 'rb') as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)

            checksum = sha256_hash.hexdigest()
            print(f"✅ Checksum: {checksum}")

            # Step 6: Save backup metadata
            backup_info = {
                'filename': backup_filename,
                'path': str(backup_path),
                'timestamp': timestamp,
                'size_bytes': backup_size,
                'size_mb': round(backup_size / (1024*1024), 2),
                'original_file_count': original_file_count,
                'extracted_file_count': extracted_file_count,
                'symlinks_skipped': symlinks_skipped,
                'recovery_rate': round(recovery_rate, 2),
                'sha256_checksum': checksum,
                'wordpress_path': str(self.wordpress_path),
                'verified': True
            }

            metadata_path = self.backup_dir / f"{backup_filename}.metadata.json"
            with open(metadata_path, 'w') as f:
                json.dump(backup_info, f, indent=2)

            success_msg = (
                f"\n{'='*60}\n"
                f"✅ BACKUP CREATED & VERIFIED SUCCESSFULLY\n"
                f"{'='*60}\n"
                f"Filename: {backup_filename}\n"
                f"Size: {backup_info['size_mb']} MB\n"
                f"Files: {original_file_count:,} (symlinks excluded: {symlinks_skipped})\n"
                f"Recovery rate: {recovery_rate:.2f}%\n"
                f"SHA256: {checksum}\n"
                f"Location: {backup_path}\n"
                f"{'='*60}"
            )

            print(success_msg)

            return True, success_msg, backup_info

        except Exception as e:
            return False, f"❌ Backup creation failed: {e}", None

    def quarantine_file(self, file_path: str, reason: str) -> Tuple[bool, str]:
        """
        Quarantine a malicious file

        Steps:
        1. Move file to quarantine directory
        2. Remove all permissions (chmod 0o400 - read-only for owner)
        3. Create WARNING.txt with quarantine reason

        Args:
            file_path: Path to file to quarantine
            reason: Reason for quarantine (malware description)

        Returns:
            Tuple of (success: bool, message: str)
        """
        try:
            file_path = Path(file_path)

            # Validate file exists
            if not file_path.exists():
                return False, f"❌ File not found: {file_path}"

            # Don't quarantine symlinks
            if file_path.is_symlink():
                return False, f"❌ Cannot quarantine symlink: {file_path}"

            # Create quarantine subdirectory structure
            relative_path = file_path.relative_to(self.wordpress_path)
            quarantine_path = self.quarantine_dir / relative_path
            quarantine_path.parent.mkdir(parents=True, exist_ok=True)

            # Move file to quarantine
            shutil.move(str(file_path), str(quarantine_path))

            # Remove all permissions (read-only for owner only)
            os.chmod(quarantine_path, 0o400)

            # Create WARNING.txt
            warning_path = quarantine_path.parent / f"{quarantine_path.name}.WARNING.txt"
            warning_content = (
                f"⚠️  QUARANTINED MALWARE FILE ⚠️\n"
                f"{'='*60}\n\n"
                f"File: {quarantine_path.name}\n"
                f"Original location: {file_path}\n"
                f"Quarantined: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
                f"Reason:\n{reason}\n\n"
                f"{'='*60}\n"
                f"SECURITY NOTICE:\n"
                f"- This file has been moved to quarantine\n"
                f"- Permissions set to read-only (0o400)\n"
                f"- DO NOT execute or restore without thorough analysis\n"
                f"- Original file has been removed from WordPress\n"
                f"{'='*60}\n"
            )

            with open(warning_path, 'w') as f:
                f.write(warning_content)

            success_msg = (
                f"✅ File quarantined successfully:\n"
                f"  Original: {file_path}\n"
                f"  Quarantine: {quarantine_path}\n"
                f"  Permissions: 0o400 (read-only)\n"
                f"  Warning file: {warning_path.name}"
            )

            return True, success_msg

        except Exception as e:
            return False, f"❌ Quarantine failed: {e}"

    def rollback_changes(self, backup_info: Dict) -> Tuple[bool, str]:
        """
        Rollback WordPress to backup state

        Args:
            backup_info: Backup metadata dict from create_complete_backup()

        Returns:
            Tuple of (success: bool, message: str)
        """
        try:
            backup_path = Path(backup_info['path'])

            # Validate backup exists
            if not backup_path.exists():
                return False, f"❌ Backup file not found: {backup_path}"

            # Verify checksum
            print(f"🔍 Verifying backup integrity...")
            sha256_hash = hashlib.sha256()
            with open(backup_path, 'rb') as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)

            current_checksum = sha256_hash.hexdigest()
            original_checksum = backup_info['sha256_checksum']

            if current_checksum != original_checksum:
                return False, (
                    f"❌ Backup integrity check failed:\n"
                    f"  Expected: {original_checksum}\n"
                    f"  Current:  {current_checksum}\n"
                    f"  Backup file may be corrupted!"
                )

            print(f"✅ Backup integrity verified: {current_checksum}")

            # Create temporary directory for extraction
            print(f"\n📦 Extracting backup...")

            with tempfile.TemporaryDirectory() as temp_dir:
                # Extract backup
                with tarfile.open(backup_path, 'r:gz') as tar:
                    tar.extractall(temp_dir, filter='data')

                extracted_files = sum(1 for _ in Path(temp_dir).rglob('*') if _.is_file())
                print(f"✅ Extracted {extracted_files:,} files")

                # Delete current WordPress files (except wp-config.php as safety)
                print(f"\n🗑️  Removing current WordPress files...")

                files_removed = 0
                for item in self.wordpress_path.iterdir():
                    if item.name == 'wp-config.php':
                        print(f"  ⚠️  Preserved: wp-config.php (safety measure)")
                        continue

                    try:
                        if item.is_file() or item.is_symlink():
                            item.unlink()
                            files_removed += 1
                        elif item.is_dir():
                            shutil.rmtree(item)
                            files_removed += 1
                    except Exception as e:
                        print(f"  ⚠️  Could not remove {item}: {e}")

                print(f"✅ Removed {files_removed:,} items")

                # Restore from backup
                print(f"\n📥 Restoring backup files...")

                files_restored = 0
                for item in Path(temp_dir).iterdir():
                    dest = self.wordpress_path / item.name

                    try:
                        if item.is_file():
                            shutil.copy2(item, dest)
                            files_restored += 1
                        elif item.is_dir():
                            shutil.copytree(item, dest)
                            files_restored += 1
                    except Exception as e:
                        print(f"  ⚠️  Could not restore {item}: {e}")

                print(f"✅ Restored {files_restored:,} items")

            success_msg = (
                f"\n{'='*60}\n"
                f"✅ ROLLBACK COMPLETED SUCCESSFULLY\n"
                f"{'='*60}\n"
                f"Backup: {backup_info['filename']}\n"
                f"Files restored: {files_restored:,}\n"
                f"WordPress restored to state from: {backup_info['timestamp']}\n"
                f"{'='*60}"
            )

            print(success_msg)

            return True, success_msg

        except Exception as e:
            return False, f"❌ Rollback failed: {e}"

    def dry_run_report(self, proposed_changes: List[Dict]) -> str:
        """
        Generate a dry-run report showing proposed changes without applying them

        Args:
            proposed_changes: List of dicts with 'action', 'file', 'description'

        Returns:
            Formatted report string
        """
        report = [
            f"\n{'='*60}",
            f"DRY RUN - PROPOSED CHANGES (NOT APPLIED)",
            f"{'='*60}\n",
            f"Total changes: {len(proposed_changes)}\n"
        ]

        # Group by action type
        actions_by_type = {}
        for change in proposed_changes:
            action = change.get('action', 'unknown')
            if action not in actions_by_type:
                actions_by_type[action] = []
            actions_by_type[action].append(change)

        # Summary by action type
        report.append("Summary by action type:")
        for action, changes in actions_by_type.items():
            report.append(f"  {action}: {len(changes)} files")
        report.append("")

        # Detailed changes
        report.append("Detailed changes:\n")

        for i, change in enumerate(proposed_changes, 1):
            action = change.get('action', 'unknown')
            file = change.get('file', 'N/A')
            description = change.get('description', 'No description')

            report.append(f"{i}. [{action.upper()}] {file}")
            report.append(f"   {description}\n")

        report.append(f"{'='*60}")
        report.append("This is a DRY RUN - no changes have been applied")
        report.append("Review carefully before proceeding with actual changes")
        report.append(f"{'='*60}\n")

        return "\n".join(report)


# Standalone utility functions

def format_file_size(size_bytes: int) -> str:
    """Format file size in human-readable format"""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size_bytes < 1024.0:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024.0
    return f"{size_bytes:.1f} PB"


def verify_backup_integrity(backup_path: Path, expected_checksum: str) -> bool:
    """
    Verify backup file integrity using SHA256 checksum

    Args:
        backup_path: Path to backup file
        expected_checksum: Expected SHA256 checksum

    Returns:
        True if checksums match, False otherwise
    """
    sha256_hash = hashlib.sha256()
    with open(backup_path, 'rb') as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)

    return sha256_hash.hexdigest() == expected_checksum
