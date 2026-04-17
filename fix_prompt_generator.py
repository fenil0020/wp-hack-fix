#!/usr/bin/env python3
"""
WordPress Security Audit — Fix Prompt Generator

Generates a path-agnostic CLI agent fix prompt from a security audit report.
The prompt is designed to be pasted into Claude CLI alongside a CLAUDE.md
that governs the agent's safety behaviour.

Usage::

    from fix_prompt_generator import FixPromptGenerator
    from pathlib import Path
    import json

    with open("security-report-triaged.json") as f:
        report = json.load(f)

    prompt = FixPromptGenerator().generate(
        report,
        client_name="Acme Corp",
        output_path=Path("fix-prompt.md"),
    )

No module-level side effects — safe to import anywhere.
"""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_MAX_CODE_LINES = 50
_TRUNCATION_MARKER = "# ... (truncated — see full file for remaining lines)"

_MANUAL_CLASSIFICATIONS = {"MANUAL_REVIEW", "DO_NOT_AUTO_FIX"}

# Regex to detect any absolute-path prefix.  Used only in the safety guard.
_ABS_PATH_RE = re.compile(r"(/home/|/var/|/root/|/usr/|/etc/|/srv/|[A-Za-z]:\\)")


class FixPromptGenerator:
    """
    Generates a structured markdown prompt for a Claude CLI fix agent.

    The prompt is path-agnostic — all file references use relative paths
    as stored in the findings (relative to WordPress root).  The agent
    running the prompt discovers the absolute WordPress root itself.

    Example::

        gen = FixPromptGenerator()
        prompt = gen.generate(report_dict, client_name="My Site")
    """

    # Severity processing order (highest to lowest)
    SEVERITY_ORDER: list[str] = ["critical", "high", "medium", "low"]

    PHASE_LABELS: dict[str, str] = {
        "critical": "Phase 1 — Critical Issues",
        "high": "Phase 2 — High Issues",
        "medium": "Phase 3 — Medium Issues",
        "low": "Phase 4 — Low Issues",
    }

    PHASE_URGENCY: dict[str, str] = {
        "critical": "Active exploitation risk. Fix these immediately — before anything else.",
        "high": "Significant risk. Fix before deploying any other changes.",
        "medium": "Moderate risk. Fix in this session.",
        "low": "Low risk. Fix now — do not defer.",
    }

    # ---------------------------------------------------------------------------
    # Public API
    # ---------------------------------------------------------------------------

    def generate(
        self,
        report: dict[str, Any] | None,
        client_name: str | None = None,
        output_path: Path | None = None,
    ) -> str:
        """
        Generate a CLI agent fix prompt from a security audit report.

        Supports both triaged format (``verified_findings`` key) and the
        legacy format (``issues`` key).  Triaged format takes precedence
        when both keys are present and ``verified_findings`` is non-empty.

        Args:
            report: Dict loaded from ``security-report.json`` or
                ``security-report-triaged.json``.
            client_name: Site / client name.  Takes precedence over
                ``report['client_name']`` when provided.
            output_path: If given, the prompt is written to this path as
                UTF-8 text.  Parent directories are created automatically.

        Returns:
            The complete markdown prompt as a single string.

        Raises:
            ValueError: If *report* is ``None`` or not a ``dict``.
        """
        if report is None:
            raise ValueError("report cannot be None")
        if not isinstance(report, dict):
            raise ValueError(
                f"report must be a dict, got {type(report).__name__}"
            )

        issues = self._get_issues(report)
        resolved_client = (
            client_name
            or report.get("client_name")
            or "Unknown Client"
        )
        scan_date = (
            report.get("scan_date")
            or report.get("scan_timestamp", "")[:10]
            or datetime.now().strftime("%Y-%m-%d")
        )

        fixable, manual = self._split_issues(issues)
        grouped = self._group_by_severity(fixable)

        sections: list[str] = [
            self._render_header(resolved_client, scan_date, issues),
            self._render_preamble(),
            self._render_setup(),
        ]

        for severity in self.SEVERITY_ORDER:
            sev_issues = grouped.get(severity, [])
            if sev_issues:
                sections.append(self._render_phase(severity, sev_issues))

        if manual:
            sections.append(self._render_manual_review(manual))

        sections.append(self._render_final_verification())
        sections.append(self._render_fix_log(issues))

        prompt = "\n\n".join(sections)
        prompt = self._safety_check(prompt)

        if output_path is not None:
            output_path = Path(output_path)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(prompt, encoding="utf-8")

        return prompt

    # ---------------------------------------------------------------------------
    # Data helpers
    # ---------------------------------------------------------------------------

    def _get_issues(self, report: dict[str, Any]) -> list[dict[str, Any]]:
        """
        Return the issue list from a report dict.

        Prefers ``verified_findings`` (triaged format) when it is present
        and non-empty.  Falls back to ``issues`` (legacy format).
        Always returns a list; never returns ``None``.
        """
        verified = report.get("verified_findings")
        if verified and isinstance(verified, list):
            return verified
        raw = report.get("issues")
        if isinstance(raw, list):
            return raw
        return []

    def _split_issues(
        self, issues: list[dict[str, Any]]
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """
        Partition issues into fixable and manual-review buckets.

        An issue is placed in *manual* when its ``auto_fix_classification``
        is ``"MANUAL_REVIEW"`` or ``"DO_NOT_AUTO_FIX"`` (case-sensitive, as
        the field is set by the classifier).  Issues that have no
        ``auto_fix_classification`` field are treated as fixable.

        Returns:
            ``(fixable, manual)`` — two lists of issue dicts.
        """
        fixable: list[dict[str, Any]] = []
        manual: list[dict[str, Any]] = []
        for issue in issues:
            clf = issue.get("auto_fix_classification", "")
            if clf in _MANUAL_CLASSIFICATIONS:
                manual.append(issue)
            else:
                fixable.append(issue)
        return fixable, manual

    def _group_by_severity(
        self, issues: list[dict[str, Any]]
    ) -> dict[str, list[dict[str, Any]]]:
        """
        Group issues by normalised lowercase severity.

        Severity values are lowercased before grouping.  Any value not in
        ``SEVERITY_ORDER`` (e.g. an empty string or a custom label) is
        placed in ``"low"``.

        Returns:
            Dict keyed by severity string (``"critical"``, ``"high"``,
            ``"medium"``, ``"low"``).  Only keys with at least one issue
            are present in the result.
        """
        groups: dict[str, list[dict[str, Any]]] = {}
        for issue in issues:
            raw = issue.get("severity") or "low"
            sev = str(raw).lower().strip()
            if sev not in self.SEVERITY_ORDER:
                sev = "low"
            groups.setdefault(sev, []).append(issue)
        return groups

    def _get_confidence(self, issue: dict[str, Any]) -> int | None:
        """
        Return the best available confidence value for an issue as an int.

        Preference order: ``verification_confidence`` > ``final_confidence``
        > ``specialist_confidence``.  Returns ``None`` when none of these
        fields are present or when all present values cannot be converted
        to an integer.
        """
        for field in ("verification_confidence", "final_confidence", "specialist_confidence"):
            val = issue.get(field)
            if val is not None:
                try:
                    return int(val)
                except (TypeError, ValueError):
                    continue
        return None

    # ---------------------------------------------------------------------------
    # Section renderers
    # ---------------------------------------------------------------------------

    def _render_header(
        self,
        client_name: str,
        scan_date: str,
        all_issues: list[dict[str, Any]],
    ) -> str:
        """
        Render the top-of-document header block with client info and counts.
        """
        counts: dict[str, int] = {s: 0 for s in self.SEVERITY_ORDER}
        for issue in all_issues:
            sev = str(issue.get("severity") or "low").lower().strip()
            if sev not in counts:
                sev = "low"
            counts[sev] += 1

        total = len(all_issues)
        generated = datetime.now().strftime("%Y-%m-%d %H:%M")

        return (
            "# WordPress Security Fix Agent\n\n"
            f"**Client:** {client_name}\n"
            f"**Audit Date:** {scan_date}\n"
            f"**Total Findings:** {total} — "
            f"{counts['critical']} critical · "
            f"{counts['high']} high · "
            f"{counts['medium']} medium · "
            f"{counts['low']} low\n"
            f"**Generated:** {generated}"
        )

    def _render_preamble(self) -> str:
        """
        Render the CLAUDE.md reference block that appears before any fixes.
        """
        return (
            "---\n\n"
            "> **Before doing anything:** Read `CLAUDE.md` in this directory.\n"
            "> It governs your entire behaviour — safety rules, rollback protocol,\n"
            "> what to skip, and what to never do. This prompt provides the findings.\n"
            "> CLAUDE.md provides the rules. Both are required."
        )

    def _render_setup(self) -> str:
        """
        Render the Setup section that confirms WordPress root and creates a backup.
        """
        return (
            "---\n\n"
            "## Setup — Before You Start\n\n"
            "**Step 1 — Confirm WordPress root:**\n"
            "```bash\n"
            "ls wp-config.php\n"
            "```\n"
            "If `wp-config.php` is not present, **STOP**. You are in the wrong directory.\n"
            "Ask the user where the WordPress files are before proceeding.\n\n"
            "**Step 2 — Create a full backup:**\n"
            "```bash\n"
            'zip -r "backup-pre-fix-$(date +%Y%m%d-%H%M%S).zip" . \\\n'
            '  --exclude="*.zip" --exclude=".git/*" --exclude="node_modules/*"\n'
            "```\n"
            "Confirm the backup completed successfully (no errors, file exists on disk) "
            "before touching any files."
        )

    def _render_phase(
        self, severity: str, issues: list[dict[str, Any]]
    ) -> str:
        """
        Render one severity phase block containing all its issues.

        Args:
            severity: Lowercase severity key (``"critical"``, ``"high"``, etc.).
            issues: Non-empty list of issue dicts for this severity.
        """
        label = self.PHASE_LABELS[severity]
        urgency = self.PHASE_URGENCY[severity]
        issue_blocks = "\n\n".join(
            self._render_issue(issue)
            for issue in issues
        )
        return (
            f"---\n\n"
            f"## {label} ({len(issues)})\n\n"
            f"> {urgency}\n\n"
            f"{issue_blocks}"
        )

    def _render_issue(self, issue: dict[str, Any]) -> str:
        """
        Render a single issue block including metadata table, action, and verify.

        Args:
            issue: Issue dict from the report.
            n: 1-based index within its severity phase (unused in output but
               available for future numbering).
        """
        issue_id = str(issue.get("id") or "UNKNOWN")
        title = str(issue.get("title") or "Untitled Issue")
        severity_raw = str(issue.get("severity") or "LOW")
        severity_upper = severity_raw.upper()

        # Category preferred over raw type for the "Type" row
        category = issue.get("category") or issue.get("type") or "unknown"
        file_path = str(issue.get("file") or "")
        line = issue.get("line")
        description = str(issue.get("description") or "No description provided.")
        confidence = self._get_confidence(issue)

        # --- metadata table ---
        table_rows = [
            "| | |",
            "|---|---|",
            f"| **Severity** | {severity_upper} |",
            f"| **Type** | {category} |",
            f"| **File** | `{file_path}` |" if file_path else "| **File** | *(unknown)* |",
        ]
        if line and isinstance(line, int) and line > 0:
            table_rows.append(f"| **Line** | {line} |")
        if confidence is not None:
            table_rows.append(f"| **Confidence** | {confidence}% |")

        table = "\n".join(table_rows)

        # --- action + verify ---
        action_block, verify_block = self._build_action_and_verify(issue, file_path)

        parts: list[str] = [
            f"---\n\n### [{issue_id}] {title}\n\n{table}",
            f"**What this is:**\n{description}",
            action_block,
        ]
        if verify_block:
            parts.append(f"**Verify:**\n```bash\n{verify_block}\n```")

        return "\n\n".join(parts)

    def _build_action_and_verify(
        self, issue: dict[str, Any], file_path: str
    ) -> tuple[str, str]:
        """
        Build the action block and verify command for a single issue.

        Returns:
            ``(action_block, verify_command)`` — both are plain strings.
            ``verify_command`` is empty when no verification is applicable.
        """
        requires_deletion = issue.get("requires_deletion") is True
        clf = issue.get("auto_fix_classification", "") or ""
        component_path = issue.get("component_path") or ""
        component_type = str(issue.get("component_type") or "component")
        component_name = issue.get("component_name") or ""

        vulnerable_code = issue.get("vulnerable_code") or ""
        fix_code = issue.get("fix_code") or ""
        recommended_fix = issue.get("recommended_fix") or ""
        line = issue.get("line")

        # ------------------------------------------------------------------
        # Case 1 — Delete entire component (malware / unsafe plugin/theme)
        # ------------------------------------------------------------------
        if requires_deletion or clf == "DELETE_COMPONENT":
            # Prefer explicit component_path; fall back to deriving from file
            if component_path:
                delete_target = component_path.rstrip("/")
            elif file_path:
                # For a whole-component deletion the target is the parent
                # directory (e.g. wp-content/plugins/bad-plugin/), not the
                # individual file, unless the file itself is isolated.
                p = Path(file_path)
                # If file is inside a recognised WP subtree, use the immediate
                # plugin/theme directory (2 levels under wp-content/plugins or
                # wp-content/themes).
                parts = p.parts
                try:
                    wp_content_idx = next(
                        i for i, part in enumerate(parts) if part == "wp-content"
                    )
                    sub_type_idx = wp_content_idx + 1  # "plugins" or "themes"
                    component_dir_idx = sub_type_idx + 1
                    if component_dir_idx < len(parts):
                        delete_target = str(
                            Path(*parts[: component_dir_idx + 1])
                        )
                    else:
                        delete_target = file_path
                except StopIteration:
                    # Not under wp-content — delete the parent folder
                    parent = p.parent
                    delete_target = str(parent) if str(parent) != "." else file_path
            else:
                delete_target = component_name or "the malicious component"

            label = f"Action — Delete entire {component_type}"
            action = f"**{label}:**\n```bash\nrm -rf {delete_target}\n```"

            # Verify command
            if component_type == "plugin":
                verify = "wp plugin list\nwp core verify-checksums"
            else:
                verify = "wp core verify-checksums"

            return action, verify

        # ------------------------------------------------------------------
        # Case 2 — Both vulnerable_code and fix_code present
        # ------------------------------------------------------------------
        if vulnerable_code and fix_code:
            current_block = self._code_block(vulnerable_code, "php")
            fixed_block = self._code_block(fix_code, "php")
            location = f" at line {line}" if (line and isinstance(line, int) and line > 0) else ""
            action = (
                f"**Current code:**\n{current_block}\n\n"
                f"**Fixed code:**\n{fixed_block}\n\n"
                f"**Action:** Replace the current code with the fixed code "
                f"in `{file_path}`{location}."
            )
            verify = f"php -l {file_path}" if file_path.endswith(".php") else ""
            return action, verify

        # ------------------------------------------------------------------
        # Case 3 — fix_code only (no vulnerable_code)
        # ------------------------------------------------------------------
        if fix_code:
            fixed_block = self._code_block(fix_code, "php")
            action = (
                f"**Fix code:**\n{fixed_block}\n\n"
                f"**Action:** Apply the fix code to `{file_path}`."
            )
            verify = f"php -l {file_path}" if file_path.endswith(".php") else ""
            return action, verify

        # ------------------------------------------------------------------
        # Case 4 — recommended_fix only (text description)
        # ------------------------------------------------------------------
        if recommended_fix:
            action = f"**Action:**\n{recommended_fix}"
            verify = f"php -l {file_path}" if file_path.endswith(".php") else ""
            return action, verify

        # ------------------------------------------------------------------
        # Case 5 — Nothing available
        # ------------------------------------------------------------------
        action = "**Action:** Review this issue manually — no automated fix available."
        return action, ""

    def _render_manual_review(self, issues: list[dict[str, Any]]) -> str:
        """
        Render the manual-review section listing issues that need a human decision.
        """
        header = (
            "---\n\n"
            f"## Issues Requiring Manual Review ({len(issues)})\n\n"
            "These issues need a human decision before any action is taken.\n"
            "Do **not** skip them — review each one and document what you did.\n\n"
            "| ID | Severity | Title | File |\n"
            "|----|----------|-------|------|"
        )
        rows: list[str] = []
        for issue in issues:
            issue_id = str(issue.get("id") or "")
            sev = str(issue.get("severity") or "").upper()
            title = str(issue.get("title") or "")
            file_path = str(issue.get("file") or "")
            rows.append(f"| {issue_id} | {sev} | {title} | `{file_path}` |")

        return header + "\n" + "\n".join(rows)

    def _render_final_verification(self) -> str:
        """
        Render the final-verification section with WordPress integrity checks,
        HTTP smoke tests, and Playwright UI verification steps.
        """
        return (
            "---\n\n"
            "## Final Verification\n\n"
            "After applying **all** fixes, run the following:\n\n"
            "### WordPress Integrity\n"
            "```bash\n"
            "wp core verify-checksums\n"
            "wp plugin verify-checksums --all\n"
            "wp db check\n"
            'wp eval \'echo "WordPress OK\\n";\'\n'
            "```\n\n"
            "### HTTP Smoke Test\n"
            "```bash\n"
            "WP_HOME=$(wp option get siteurl 2>/dev/null)\n"
            'curl -o /dev/null -s -w "Homepage:   %{http_code}\\n" "${WP_HOME}/"\n'
            'curl -o /dev/null -s -w "Login page: %{http_code}\\n" "${WP_HOME}/wp-login.php"\n'
            'curl -o /dev/null -s -w "WP Admin:   %{http_code}\\n" "${WP_HOME}/wp-admin/"\n'
            "```\n"
            "Expected: `200` or `302` for all. Any `5xx` means stop and investigate.\n\n"
            "### UI & Form Testing (Playwright MCP)\n\n"
            "Use Playwright MCP to verify the site is working in a real browser:\n\n"
            "1. **Homepage** — navigate to `siteurl` (from wp-config.php or "
            "`wp option get siteurl`).\n"
            "   Confirm: page loads, no white screen, no visible PHP errors, "
            "no JS console errors.\n\n"
            "2. **Login form** — navigate to `/wp-login.php`.\n"
            "   Confirm: form is present, submitting with test credentials "
            "completes without a 500 error.\n\n"
            "3. **Contact / Enquiry form** — if visible on the site, fill all fields and submit.\n"
            "   Confirm: success message appears, no error page.\n\n"
            "4. **WooCommerce** (only if active — check with "
            "`wp plugin is-active woocommerce`):\n"
            "   - Navigate to any product page. Confirm it loads.\n"
            "   - Click \"Add to Cart\". Confirm cart updates.\n"
            "   - Navigate to `/cart/`. Confirm cart page loads correctly."
        )

    def _render_fix_log(self, all_issues: list[dict[str, Any]]) -> str:
        """
        Render the fix-log table that the agent fills in as it works.
        """
        header = (
            "---\n\n"
            "## Fix Log\n\n"
            "Update this table as you work through each issue:\n\n"
            "| Issue ID | Title | Status | Notes |\n"
            "|----------|-------|--------|-------|"
        )
        rows: list[str] = []
        for issue in all_issues:
            issue_id = str(issue.get("id") or "")
            title = str(issue.get("title") or "")
            truncated_title = (title[:60] + "…") if len(title) > 60 else title
            rows.append(f"| {issue_id} | {truncated_title} | | |")

        return header + "\n" + "\n".join(rows)

    # ---------------------------------------------------------------------------
    # Utility helpers
    # ---------------------------------------------------------------------------

    def _code_block(self, code: str, language: str = "") -> str:
        """
        Wrap *code* in a fenced markdown code block.

        If *code* exceeds ``_MAX_CODE_LINES`` lines, the block is truncated
        and a comment line is appended to indicate truncation.

        Args:
            code: Source code string (may contain newlines).
            language: Language hint for syntax highlighting (e.g. ``"php"``).

        Returns:
            Fenced markdown code block string.
        """
        lines = code.splitlines()
        if len(lines) > _MAX_CODE_LINES:
            lines = lines[:_MAX_CODE_LINES] + [_TRUNCATION_MARKER]
        body = "\n".join(lines)
        fence = "```"
        return f"{fence}{language}\n{body}\n{fence}"

    @staticmethod
    def _safety_check(prompt: str) -> str:
        """
        Assert that no absolute filesystem path has leaked into the output.

        This is a belt-and-suspenders guard — all renderers use verbatim
        relative paths from the report, so this should never trigger in
        normal operation.  If an absolute path is detected, the offending
        segment is replaced with a ``[PATH REDACTED]`` placeholder and the
        substitution is noted in-place so the agent knows to investigate.

        Args:
            prompt: The assembled prompt string.

        Returns:
            The prompt string, clean of any absolute path prefixes.
        """
        return _ABS_PATH_RE.sub("[PATH REDACTED]/", prompt)
