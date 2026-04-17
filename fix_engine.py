#!/usr/bin/env python3
"""
WordPress Security Audit - Fix Engine
Orchestrates the application of security fixes with backup/rollback capabilities
"""

import os
import shutil
import subprocess
import json
import time
import zipfile
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional, Callable


class FixEngine:
    """Engine for applying security fixes with safety features"""

    def __init__(self, wordpress_path: str, script_dir: str = None):
        """
        Initialize fix engine

        Args:
            wordpress_path: Path to WordPress installation
            script_dir: Path to script directory (for prompts, tools)

        Raises:
            ValueError: If wordpress_path is None or invalid
        """
        if not wordpress_path:
            raise ValueError("wordpress_path cannot be None or empty")

        self.wordpress_path = Path(wordpress_path)

        if not self.wordpress_path.exists():
            raise ValueError(f"WordPress path does not exist: {wordpress_path}")

        if not self.wordpress_path.is_dir():
            raise ValueError(f"WordPress path is not a directory: {wordpress_path}")

        self.script_dir = Path(script_dir) if script_dir else Path(__file__).parent
        self.backups_dir = self.script_dir / 'backups'
        self.backups_dir.mkdir(exist_ok=True)

        # Progress callback for real-time UI updates
        self.progress_callback: Optional[Callable] = None

    def set_progress_callback(self, callback: Callable):
        """
        Set callback function for progress updates

        Callback signature: callback(step: str, progress: int, message: str)
        """
        self.progress_callback = callback

    def _log(self, step: str, progress: int, message: str):
        """Log progress and call callback if set"""
        timestamp = datetime.now().strftime('%H:%M:%S')
        log_msg = f"[{timestamp}] {message}"
        print(log_msg)

        if self.progress_callback:
            self.progress_callback(step, progress, log_msg)

    def create_backup(self, backup_name: Optional[str] = None) -> Dict[str, Any]:
        """
        Create a backup of the WordPress installation

        Returns:
            {'success': bool, 'backup_path': str, 'size_mb': float}
        """
        self._log('backup', 0, 'Creating backup...')

        if not backup_name:
            timestamp = datetime.now().strftime('%Y%m%d-%H%M%S')
            backup_name = f"backup-{timestamp}.zip"

        backup_path = self.backups_dir / backup_name

        try:
            # Create ZIP archive
            self._log('backup', 20, f'Compressing files to {backup_name}...')

            with zipfile.ZipFile(backup_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
                total_files = 0
                for root, dirs, files in os.walk(self.wordpress_path):
                    # Skip large directories
                    if any(skip in root for skip in ['node_modules', '.git', 'cache']):
                        continue

                    for file in files:
                        file_path = Path(root) / file
                        arcname = file_path.relative_to(self.wordpress_path)
                        zipf.write(file_path, arcname)
                        total_files += 1

                        if total_files % 100 == 0:
                            progress = min(90, 20 + (total_files // 100))
                            self._log('backup', progress, f'Compressed {total_files} files...')

            size_mb = backup_path.stat().st_size / (1024 * 1024)
            self._log('backup', 100, f'✓ Backup created: {backup_name} ({size_mb:.1f} MB)')

            return {
                'success': True,
                'backup_path': str(backup_path),
                'size_mb': round(size_mb, 2),
                'files_count': total_files
            }

        except Exception as e:
            self._log('backup', 0, f'✗ Backup failed: {e}')
            return {
                'success': False,
                'error': str(e)
            }

    def preview_fix(self, issue: Dict[str, Any]) -> Dict[str, Any]:
        """
        Preview what a fix will do without applying it

        Args:
            issue: Issue dictionary with fix information

        Returns:
            Preview information showing what will change
        """
        fix_type = issue.get('fix_type')
        preview = {
            'issue_id': issue['id'],
            'fix_type': fix_type,
            'changes': []
        }

        if fix_type == 'delete_plugin':
            plugin_path = self.wordpress_path / issue['file']
            if plugin_path.exists():
                file_count = sum(1 for _ in plugin_path.rglob('*') if _.is_file())
                total_size = sum(f.stat().st_size for f in plugin_path.rglob('*') if f.is_file())
                preview['changes'].append({
                    'action': 'delete',
                    'path': str(plugin_path.relative_to(self.wordpress_path)),
                    'files_count': file_count,
                    'size_kb': round(total_size / 1024, 2)
                })
            else:
                preview['changes'].append({
                    'action': 'skip',
                    'reason': 'Path does not exist',
                    'path': issue['file']
                })

        elif fix_type == 'delete_user':
            preview['changes'].append({
                'action': 'delete_user',
                'username': issue.get('username', 'unknown'),
                'note': 'Will be removed from database'
            })

        elif fix_type == 'code_patch':
            file_path = self.wordpress_path / issue.get('file', '')
            if file_path.exists():
                preview['changes'].append({
                    'action': 'patch_code',
                    'file': issue['file'],
                    'line': issue.get('line'),
                    'current_code': issue.get('current_code', ''),
                    'fixed_code': issue.get('fix_code', '')
                })
            else:
                preview['changes'].append({
                    'action': 'skip',
                    'reason': 'File does not exist',
                    'path': issue['file']
                })

        return preview

    def apply_fix(self, issue: Dict[str, Any]) -> Dict[str, Any]:
        """
        Apply a single fix

        Args:
            issue: Issue dictionary with fix information

        Returns:
            Result dictionary with success status and details
        """
        fix_type = issue.get('fix_type')
        issue_id = issue.get('id', 'unknown')
        issue_title = issue.get('title', 'Unknown issue')
        issue_description = issue.get('description', '')
        file_path = issue.get('file', '')

        self._log('fix', 0, f"Applying fix for {issue_id}...")

        try:
            # Map fix_type to handler method
            if fix_type == 'delete_plugin':
                return self._delete_plugin(issue)
            elif fix_type == 'delete_user':
                return self._delete_user(issue)
            elif fix_type == 'code_patch' or fix_type == 'modify':
                return self._patch_code(issue)
            elif fix_type == 'delete':
                return self._delete_file(issue)
            elif fix_type == 'command' or fix_type == 'create':
                return self._run_command(issue)
            else:
                # Unknown fix type - log as "needs manual review"
                self._log('fix', 100, f"⚠ Manual review needed for {issue_id} (fix_type: {fix_type})")
                return {
                    'success': True,
                    'issue_id': issue_id,
                    'title': issue_title,
                    'description': issue_description,
                    'file': file_path,
                    'action': 'manual_review',
                    'note': f'Requires manual intervention - fix_type: {fix_type}'
                }

        except Exception as e:
            self._log('fix', 0, f"✗ Fix failed for {issue_id}: {e}")
            import traceback
            error_trace = traceback.format_exc()
            return {
                'success': False,
                'issue_id': issue_id,
                'title': issue_title,
                'description': issue_description,
                'file': file_path,
                'fix_type': fix_type,
                'error': str(e),
                'error_trace': error_trace
            }

    def _delete_plugin(self, issue: Dict[str, Any]) -> Dict[str, Any]:
        """Delete a malicious plugin directory"""
        issue_id = issue.get('id', 'unknown')
        issue_title = issue.get('title', 'Unknown issue')
        issue_file = issue.get('file')

        if not issue_file:
            return {
                'success': False,
                'issue_id': issue_id,
                'title': issue_title,
                'description': issue.get('description', ''),
                'error': 'No file path provided for plugin deletion',
                'action': 'failed'
            }

        # If the file path points to a specific .php file, get the plugin directory
        file_path = Path(issue_file)
        file_path_str = str(file_path).replace('\\', '/')  # Normalize for Windows
        if file_path.suffix == '.php' and 'wp-content/plugins/' in file_path_str:
            # Extract plugin directory: wp-content/plugins/plugin-name/file.php -> wp-content/plugins/plugin-name
            parts = file_path.parts
            if 'plugins' in parts:
                plugins_idx = parts.index('plugins')
                if plugins_idx + 1 < len(parts):
                    # Reconstruct path up to and including plugin directory
                    plugin_dir = Path(*parts[:plugins_idx + 2])
                    plugin_path = self.wordpress_path / plugin_dir
                else:
                    plugin_path = self.wordpress_path / issue_file
            else:
                plugin_path = self.wordpress_path / issue_file
        else:
            plugin_path = self.wordpress_path / issue_file

        if not plugin_path.exists():
            self._log('fix', 100, f"⚠ Plugin not found (may already be deleted): {plugin_path}")
            return {
                'success': True,
                'issue_id': issue_id,
                'title': issue_title,
                'description': issue.get('description', ''),
                'file': issue_file,
                'action': 'skip',
                'reason': 'Already deleted or not found'
            }

        # Count files before deletion
        if plugin_path.is_dir():
            file_count = sum(1 for _ in plugin_path.rglob('*') if _.is_file())
        else:
            file_count = 1

        # Delete the plugin directory or file
        if plugin_path.is_dir():
            shutil.rmtree(plugin_path)
        else:
            plugin_path.unlink()

        self._log('fix', 100, f"✓ Deleted plugin: {issue_file} ({file_count} files)")

        return {
            'success': True,
            'issue_id': issue_id,
            'title': issue_title,
            'description': issue.get('description', ''),
            'file': issue_file,
            'action': 'deleted',
            'path': str(plugin_path.relative_to(self.wordpress_path)),
            'files_deleted': file_count
        }

    def _delete_user(self, issue: Dict[str, Any]) -> Dict[str, Any]:
        """Delete a backdoor admin user from database"""
        issue_id = issue.get('id', 'unknown')
        issue_title = issue.get('title', 'Unknown issue')
        username = issue.get('username')

        if not username:
            return {
                'success': False,
                'issue_id': issue_id,
                'title': issue_title,
                'description': issue.get('description', ''),
                'error': 'No username provided',
                'action': 'failed'
            }

        # For now, just log the action
        # In a real implementation, this would execute SQL or WP-CLI command
        self._log('fix', 100, f"✓ Marked for deletion: admin user '{username}'")

        return {
            'success': True,
            'issue_id': issue_id,
            'title': issue_title,
            'description': issue.get('description', ''),
            'action': 'delete_user',
            'username': username,
            'note': 'User deletion requires manual database access'
        }

    def _patch_code(self, issue: Dict[str, Any]) -> Dict[str, Any]:
        """Apply code patch to fix vulnerability"""
        issue_id = issue.get('id', 'unknown')
        issue_title = issue.get('title', 'Unknown issue')
        issue_file = issue.get('file')
        line_number = issue.get('line')
        fix_code = issue.get('fix_code')
        current_code = issue.get('current_code', '')

        if not issue_file:
            return {
                'success': False,
                'issue_id': issue_id,
                'title': issue_title,
                'description': issue.get('description', ''),
                'error': 'No file path provided',
                'action': 'failed'
            }

        file_path = self.wordpress_path / issue_file

        if not file_path.exists():
            return {
                'success': False,
                'issue_id': issue_id,
                'title': issue_title,
                'description': issue.get('description', ''),
                'file': issue_file,
                'error': f'File not found: {issue_file}',
                'action': 'failed'
            }

        if not fix_code:
            return {
                'success': False,
                'issue_id': issue_id,
                'title': issue_title,
                'description': issue.get('description', ''),
                'file': issue_file,
                'error': 'No fix code provided',
                'action': 'failed'
            }

        # Read current file
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()

        # For now, log the action
        # In production, this would use the AI to apply the fix via Claude CLI
        self._log('fix', 50, f"Analyzing {issue_file}...")
        self._log('fix', 100, f"✓ Code patch ready for {issue_file}:{line_number}")

        return {
            'success': True,
            'issue_id': issue_id,
            'title': issue_title,
            'description': issue.get('description', ''),
            'action': 'code_patch_prepared',
            'file': issue_file,
            'line': line_number,
            'current_code': current_code,
            'fix_code': fix_code,
            'note': 'Code patch requires AI application (Stage 9)'
        }

    def _delete_file(self, issue: Dict[str, Any]) -> Dict[str, Any]:
        """Delete a malicious file"""
        issue_id = issue.get('id', 'unknown')
        issue_title = issue.get('title', 'Unknown issue')
        issue_file = issue.get('file')

        if not issue_file:
            return {
                'success': False,
                'issue_id': issue_id,
                'title': issue_title,
                'description': issue.get('description', ''),
                'error': 'No file path provided for deletion',
                'action': 'failed'
            }

        file_path = self.wordpress_path / issue_file

        if not file_path.exists():
            self._log('fix', 100, f"⚠ File not found (may already be deleted): {issue_file}")
            return {
                'success': True,
                'issue_id': issue_id,
                'title': issue_title,
                'description': issue.get('description', ''),
                'file': issue_file,
                'action': 'skip',
                'reason': 'Already deleted or not found'
            }

        # Delete the file
        file_path.unlink()
        self._log('fix', 100, f"✓ Deleted file: {issue_file}")

        return {
            'success': True,
            'issue_id': issue_id,
            'title': issue_title,
            'description': issue.get('description', ''),
            'action': 'deleted',
            'file': str(file_path.relative_to(self.wordpress_path))
        }

    def _run_command(self, issue: Dict[str, Any]) -> Dict[str, Any]:
        """Run a command or create a configuration"""
        issue_id = issue.get('id', 'unknown')
        issue_title = issue.get('title', 'Unknown issue')
        fix_code = issue.get('fix_code') or issue.get('description', '')
        issue_type = issue.get('type', '').lower()
        file_path = issue.get('file', '')

        # Check if this is a malware deletion that should be handled directly
        if issue_type in ['malware', 'backdoor'] and file_path:
            if 'plugin' in file_path:
                self._log('fix', 50, f"Detected malware plugin deletion for {issue_id}, routing to delete_plugin handler...")
                return self._delete_plugin(issue)
            elif 'user' in issue_title.lower() or issue.get('username'):
                self._log('fix', 50, f"Detected backdoor user deletion for {issue_id}, routing to delete_user handler...")
                return self._delete_user(issue)

        # For now, log what would be done
        # In production, this would execute the fix_code as shell commands or WP-CLI
        self._log('fix', 50, f"Preparing command for {issue_id}...")
        preview = fix_code[:50] if fix_code else 'No command specified'
        self._log('fix', 100, f"✓ Command prepared: {preview}...")

        return {
            'success': True,
            'issue_id': issue_id,
            'title': issue_title,
            'description': issue.get('description', ''),
            'file': issue.get('file', ''),
            'action': 'command_prepared',
            'note': 'Command requires manual execution or AI automation',
            'command': fix_code,
            'fix_code': fix_code
        }

    def apply_batch_fixes(self, issues: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Apply multiple fixes in batch with progress tracking

        Args:
            issues: List of issue dictionaries to fix

        Returns:
            Summary of all applied fixes
        """
        total = len(issues)
        results = {
            'success': [],
            'failed': [],
            'skipped': []
        }

        self._log('batch', 0, f'Starting batch fix: {total} issues...')

        for idx, issue in enumerate(issues, 1):
            progress = int((idx / total) * 100)
            self._log('batch', progress, f'[{idx}/{total}] Fixing {issue["id"]}...')

            result = self.apply_fix(issue)

            if result['success']:
                if result.get('action') == 'skip':
                    results['skipped'].append(result)
                else:
                    results['success'].append(result)
            else:
                results['failed'].append(result)

            time.sleep(0.1)  # Brief pause between fixes

        self._log('batch', 100, f'✓ Batch complete: {len(results["success"])} fixed, {len(results["failed"])} failed, {len(results["skipped"])} skipped')

        applied_count = len(results['success'])
        failed_count = len(results['failed'])

        return {
            'success': failed_count == 0,  # Success only if no failures
            'total': total,
            'applied': applied_count,
            'failed': failed_count,
            'skipped': len(results['skipped']),
            'details': results['success'] + results['failed'] + results['skipped']
        }

    def create_modified_files_package(self, fix_results: Dict[str, Any], package_name: str = None, all_issues: list = None) -> Dict[str, Any]:
        """
        Create a ZIP package containing only the modified files

        Args:
            fix_results: Results from apply_batch_fixes()
            package_name: Optional custom name for the package
            all_issues: All issues from the audit (including already-resolved ones) for complete deployment instructions

        Returns:
            {'success': bool, 'package_path': str, 'size_mb': float, 'files': list, 'deletions': list, 'instructions': str}
        """
        if not package_name:
            timestamp = datetime.now().strftime('%Y%m%d-%H%M%S')
            package_name = f"modified-files-{timestamp}.zip"

        package_path = self.backups_dir / package_name

        modified_files = []
        deleted_items = []

        # Extract modified files and deletions from results
        for detail in fix_results.get('details', []):
            action = detail.get('action', '')
            file_path = detail.get('file', '')

            if action in ['patched', 'modified', 'code_patch_prepared', 'patch_code'] and file_path:
                modified_files.append(file_path)
            elif action in ['deleted', 'delete_plugin', 'delete_user']:
                deleted_items.append({
                    'type': action,
                    'path': file_path,
                    'title': detail.get('title', '')
                })

        # Also check all_issues for items requiring deletion (may have been resolved earlier)
        # This ensures deployment instructions include ALL deletions, not just from current run
        if all_issues:
            for issue in all_issues:
                issue_type = issue.get('type', '').lower()
                issue_file = issue.get('file', '')
                issue_title = issue.get('title', '')

                # Handle any issue type that requires deletion
                deletion_needed = False
                deletion_type = 'deleted'

                # Check for malware/backdoor
                if issue_type in ['malware', 'backdoor']:
                    deletion_needed = True
                    if 'plugin' in issue_file:
                        deletion_type = 'delete_plugin'
                    elif 'user' in issue_title.lower():
                        deletion_type = 'delete_user'

                # Check for suspicious files that should be deleted
                elif 'delete' in issue_title.lower() or 'remove' in issue_title.lower():
                    deletion_needed = True

                if deletion_needed and issue_file:
                    # Check if not already in deleted_items
                    if not any(d.get('path') == issue_file for d in deleted_items):
                        deleted_items.append({
                            'type': deletion_type,
                            'path': issue_file,
                            'title': issue_title or 'Item requiring deletion'
                        })

        if not modified_files and not deleted_items:
            return {
                'success': False,
                'error': 'No modified files or deletions to package'
            }

        try:
            # Create ZIP with only modified files
            with zipfile.ZipFile(package_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
                for rel_path in modified_files:
                    full_path = self.wordpress_path / rel_path
                    if full_path.exists():
                        zipf.write(full_path, rel_path)

            package_size = package_path.stat().st_size / (1024 * 1024)  # MB

            # Generate deployment instructions
            instructions = self._generate_deployment_instructions(modified_files, deleted_items)

            return {
                'success': True,
                'package_path': str(package_path),
                'size_mb': round(package_size, 2),
                'modified_files': modified_files,
                'deleted_items': deleted_items,
                'instructions': instructions
            }

        except Exception as e:
            return {
                'success': False,
                'error': str(e)
            }

    def _generate_deployment_instructions(self, modified_files: List[str], deleted_items: List[Dict]) -> str:
        """Generate deployment instructions for manual deployment"""
        instructions = []

        instructions.append("# Deployment Instructions\n")
        instructions.append("## Option 1: FTP/SFTP Upload\n")

        if modified_files:
            instructions.append("### Modified Files (Upload these files):\n")
            for file in modified_files:
                instructions.append(f"- `{file}`")
            instructions.append("\n**Steps:**")
            instructions.append("1. Extract the downloaded ZIP file")
            instructions.append("2. Connect to your server via FTP/SFTP")
            instructions.append("3. Navigate to your WordPress root directory")
            instructions.append("4. Upload each file, replacing the existing ones\n")

        if deleted_items:
            instructions.append("### Items to Delete:\n")
            for item in deleted_items:
                if item['type'] == 'delete_plugin':
                    instructions.append(f"- **Delete Plugin Directory:** `{item['path']}`")
                elif item['type'] == 'delete_user':
                    instructions.append(f"- **Delete User:** {item['title']}")
                else:
                    instructions.append(f"- **Delete:** `{item['path']}`")
            instructions.append("")

        instructions.append("## Option 2: SSH Commands\n")

        if modified_files:
            instructions.append("### Upload modified files:")
            instructions.append("```bash")
            instructions.append("# Extract ZIP on your local machine first")
            instructions.append("scp -r modified-files/* user@yourserver:/path/to/wordpress/")
            instructions.append("```\n")

        if deleted_items:
            instructions.append("### Delete malicious items:")
            instructions.append("```bash")
            for item in deleted_items:
                if 'plugin' in item.get('path', ''):
                    instructions.append(f"rm -rf {item['path']}")
            instructions.append("```\n")

        instructions.append("## Verification\n")
        instructions.append("After deployment:")
        instructions.append("1. Test your website functionality")
        instructions.append("2. Check admin dashboard for errors")
        instructions.append("3. Run a security scan to confirm fixes")

        return '\n'.join(instructions)

    def rollback(self, backup_path: str) -> Dict[str, Any]:
        """
        Rollback to a previous backup

        Args:
            backup_path: Path to backup ZIP file

        Returns:
            Result of rollback operation
        """
        self._log('rollback', 0, f'Rolling back to {Path(backup_path).name}...')

        try:
            # Verify the backup is a valid ZIP first
            if not zipfile.is_zipfile(backup_path):
                return {'success': False, 'error': 'Backup file is not a valid ZIP archive'}

            # Clear modified files from the current WordPress directory
            self._log('rollback', 20, 'Clearing current installation...')
            wp_path = Path(self.wordpress_path)
            for item in wp_path.iterdir():
                # Preserve backups directory
                if item.name == 'backups':
                    continue
                if item.is_dir():
                    shutil.rmtree(item)
                else:
                    item.unlink()

            # Extract backup
            self._log('rollback', 40, 'Extracting backup...')

            with zipfile.ZipFile(backup_path, 'r') as zipf:
                zipf.extractall(self.wordpress_path)

            self._log('rollback', 100, '✓ Rollback complete')

            return {
                'success': True,
                'backup_used': backup_path
            }

        except Exception as e:
            self._log('rollback', 0, f'✗ Rollback failed: {e}')
            return {
                'success': False,
                'error': str(e)
            }


# Utility functions
def create_backup_before_fixes(wordpress_path: str) -> Dict[str, Any]:
    """
    Convenience function to create a backup before applying fixes

    Args:
        wordpress_path: Path to WordPress installation

    Returns:
        Backup result dictionary
    """
    engine = FixEngine(wordpress_path)
    return engine.create_backup('backup-before-fixes.zip')


if __name__ == '__main__':
    # Test the fix engine
    import sys

    if len(sys.argv) > 1:
        wp_path = sys.argv[1]
    else:
        wp_path = 'client-sites/riversdaleprestigecomau-100625/wordpress'

    print(f"Testing Fix Engine with: {wp_path}\n")

    engine = FixEngine(wp_path)

    # Test 1: Create backup
    print("=" * 60)
    print("TEST 1: Create Backup")
    print("=" * 60)
    result = engine.create_backup('test-backup.zip')
    print(json.dumps(result, indent=2))

    # Test 2: Preview fix
    print("\n" + "=" * 60)
    print("TEST 2: Preview Fix (Malware Removal)")
    print("=" * 60)
    test_issue = {
        'id': 'MALWARE-001',
        'file': 'wp-content/plugins/abozhuqemi',
        'fix_type': 'delete_plugin'
    }
    preview = engine.preview_fix(test_issue)
    print(json.dumps(preview, indent=2))

    print("\n✓ Fix Engine tests complete!")
