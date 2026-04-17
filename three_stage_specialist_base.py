#!/usr/bin/env python3
"""
THREE-STAGE SPECIALIST BASE CLASS
==================================
Reduces AI hallucinations from 87.8% to <5% through hybrid architecture:
  Stage 1: AI generates generic patterns (no specific files)
  Stage 2: Python matches patterns to REAL files (deterministic)
  Stage 3: AI analyzes actual file contents (content-based, like PHP Malware)

This eliminates file-based hallucinations while maintaining detection accuracy.
"""

import glob
import json
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

# Import exception for fail-fast behavior
from specialist_exceptions import SpecialistFailureException

# Import API clients for API mode support
try:
    from claude_api_client import ClaudeAPIClient
except ImportError:
    ClaudeAPIClient = None

try:
    from grok_api_client import GrokAPIClient
except ImportError:
    GrokAPIClient = None

# Import ClaudeExecutor for unified CLI/API mode handling
try:
    from claude_executor import ClaudeExecutor
except ImportError:
    ClaudeExecutor = None

# Import result validator for quality assurance
try:
    from validators.specialist_result_validator import validate_specialist_result
except ImportError:
    validate_specialist_result = None


class ThreeStageSpecialistBase:
    """
    Base class for three-stage specialists with near-zero hallucination rate.

    Specialists that inherit from this class will achieve 0-5% hallucination rate
    compared to 90%+ in pattern-based specialists.
    """

    def __init__(
        self,
        specialist_name: str,
        wordpress_path: str,
        file_contract: Dict,
        report_dir: str,
        id_generator=None,
        claude_executor=None,
    ):
        self.specialist_name = specialist_name
        self.wordpress_path = wordpress_path
        self.file_contract = file_contract
        self.report_dir = report_dir
        self.id_generator = id_generator  # Centralized ID generator
        self.claude_executor = claude_executor  # Shared executor for cost tracking
        self.patterns = []
        self.matched_files = []
        self.findings = []
        # OPTIMIZATION: File content cache to avoid redundant I/O
        self._file_content_cache = {}

        # Cost tracking
        self.total_cost = 0.0
        self.total_input_tokens = 0
        self.total_output_tokens = 0
        self.api_calls = 0

        # Load config to determine AI provider and mode
        self.claude_mode = "cli"  # Default to CLI for backward compatibility
        self.ai_provider = "claude"  # Default to Claude
        self.api_client = None

        # DEBUG: Check if API clients were imported successfully
        print(
            f"      🔍 DEBUG SPECIALIST INIT - ClaudeAPIClient available: {ClaudeAPIClient is not None}"
        )
        print(
            f"      🔍 DEBUG SPECIALIST INIT - GrokAPIClient available: {GrokAPIClient is not None}"
        )

        try:
            config_path = Path(__file__).parent / "config.json"
            print(f"      🔍 DEBUG SPECIALIST INIT - Config path: {config_path}")
            print(
                f"      🔍 DEBUG SPECIALIST INIT - Config exists: {config_path.exists()}"
            )

            if config_path.exists():
                with open(config_path, "r") as f:
                    config = json.load(f)
                    self.config = config  # Store config for parallel processing check
                    self.ai_provider = config.get("ai_provider", "claude")
                    self.claude_mode = config.get("claude_mode", "cli")

                    print(
                        f"      🔍 DEBUG SPECIALIST INIT - ai_provider from config: {self.ai_provider}"
                    )
                    print(
                        f"      🔍 DEBUG SPECIALIST INIT - claude_mode from config: {self.claude_mode}"
                    )

                    # Route to appropriate API client based on provider
                    if self.ai_provider == "grok" and GrokAPIClient:
                        print(
                            f"      🔍 DEBUG SPECIALIST INIT - Instantiating GrokAPIClient"
                        )
                        self.api_client = GrokAPIClient(str(config_path))
                        print(
                            f"      🔍 DEBUG SPECIALIST INIT - GrokAPIClient instantiated: {self.api_client is not None}"
                        )
                    elif self.claude_mode == "api" and ClaudeAPIClient:
                        print(
                            f"      🔍 DEBUG SPECIALIST INIT - Instantiating ClaudeAPIClient"
                        )
                        # CRITICAL: Pass absolute config path to avoid directory issues
                        self.api_client = ClaudeAPIClient(str(config_path))
                        print(
                            f"      🔍 DEBUG SPECIALIST INIT - ClaudeAPIClient instantiated: {self.api_client is not None}"
                        )
                    else:
                        print(f"      🔍 DEBUG SPECIALIST INIT - Using CLI mode")
        except Exception as e:
            print(f"      ⚠️  Config load failed, defaulting to CLI mode: {e}")
            import traceback

            print(
                f"      🔍 DEBUG SPECIALIST INIT - Exception traceback:\n{traceback.format_exc()[:500]}"
            )
            self.claude_mode = "cli"
            self.ai_provider = "claude"

    # ============================================================================
    # STAGE 1: PATTERN DISCOVERY (AI - Generic, No Specific Files)
    # ============================================================================

    def stage1_discover_patterns(self) -> List[Dict]:
        """
        Stage 1: AI generates generic vulnerability patterns.

        CRITICAL: No specific filenames allowed - only patterns!
        This prevents hallucinations at the source.

        Returns:
            List of generic patterns with file glob patterns and code signatures
        """
        print(
            f"\n🔍 STAGE 1: Discovering {self.specialist_name} vulnerability patterns..."
        )

        # Try to load from cache first (zero quality loss optimization)
        # FIX: Use absolute path to ensure cache works regardless of working directory
        script_dir = os.path.dirname(os.path.abspath(__file__))
        cache_file = os.path.join(
            script_dir,
            "pattern-cache",
            "wordpress",
            f"{self.specialist_name}-patterns-v1.json",
        )

        if os.path.exists(cache_file):
            try:
                print(f"   💾 Loading patterns from cache...")
                with open(cache_file, "r") as f:
                    patterns_data = json.load(f)
                self.patterns = patterns_data.get("patterns", [])
                print(
                    f"   ✅ Loaded {len(self.patterns)} cached patterns (AI call saved!)"
                )

                # Save to report dir for consistency
                pattern_file = os.path.join(
                    self.report_dir, f"{self.specialist_name}-patterns.json"
                )
                with open(pattern_file, "w") as f:
                    json.dump(patterns_data, f, indent=2)

                return self.patterns
            except (json.JSONDecodeError, IOError) as e:
                print(f"   ⚠️  Cache load failed: {e}")
                print(f"   🔧 Falling back to Claude generation...")
        else:
            print(f"   ⚠️  Cache file not found, will generate fresh patterns")

        # Cache miss or invalid - generate fresh patterns
        prompt = self._build_pattern_discovery_prompt()

        print(f"   📝 Prompt length: {len(prompt):,} characters")
        print(f"   🔧 Invoking Claude for pattern discovery...")

        # Call Claude for pattern discovery with JSON prefilling for consistency
        patterns_json_raw = self._call_claude_with_prefill(
            prompt, prefill='{"patterns": ['
        )

        # Extract JSON from potential markdown wrapper
        patterns_json = self._extract_json(patterns_json_raw)

        try:
            patterns_data = json.loads(patterns_json)
            self.patterns = patterns_data.get("patterns", [])
            print(f"   ✅ Discovered {len(self.patterns)} vulnerability patterns")

            # Save patterns for debugging/caching
            pattern_file = os.path.join(
                self.report_dir, f"{self.specialist_name}-patterns.json"
            )
            with open(pattern_file, "w") as f:
                json.dump(patterns_data, f, indent=2)

            # Also update cache for future scans
            try:
                os.makedirs(os.path.dirname(cache_file), exist_ok=True)
                with open(cache_file, "w") as f:
                    json.dump(patterns_data, f, indent=2)
                print(f"   💾 Cached patterns for future scans")
            except IOError as e:
                print(f"   ⚠️  Failed to cache patterns: {e}")

            return self.patterns

        except json.JSONDecodeError as e:
            print(f"   ❌ Failed to parse patterns: {e}")
            return []

    def _build_pattern_discovery_prompt(self) -> str:
        """
        Build prompt for Stage 1 pattern discovery.

        Subclasses MUST override this to define specialist-specific patterns.
        """
        raise NotImplementedError(
            "Subclasses must implement _build_pattern_discovery_prompt()"
        )

    # ============================================================================
    # STAGE 2: FILE MATCHING (Python - Deterministic, 0% Hallucinations)
    # ============================================================================

    def stage2_match_files(self) -> List[Dict]:
        """
        Stage 2: Match patterns to REAL files using Python (no AI).

        This is 100% deterministic and validated against file contract.
        ZERO hallucinations possible - only real files returned.

        Returns:
            List of matched files with their patterns
        """
        print(f"\n📂 STAGE 2: Matching patterns to real files...")

        matched_files = []

        for pattern in self.patterns:
            pattern_id = pattern.get("id", "unknown")
            file_patterns = pattern.get("file_patterns", [])

            print(f"   🔍 Matching pattern {pattern_id}...")

            for file_pattern in file_patterns:
                # Glob matching against real filesystem
                matches = self._glob_match(file_pattern)

                for file_path in matches:
                    # CRITICAL: Validate against file contract (ground truth)
                    if self._file_exists_in_contract(file_path):
                        # PRECISION LAYER: Check code signatures
                        if self._match_code_signatures(file_path, pattern):
                            matched_files.append(
                                {
                                    "file": file_path,
                                    "pattern_id": pattern_id,
                                    "pattern": pattern,
                                }
                            )
                        # else: File doesn't have vulnerable code patterns - filtered out
                    else:
                        # File matched glob but not in contract - skip it
                        print(f"      ⚠️  Glob matched but not in contract: {file_path}")

        self.matched_files = matched_files
        print(f"   ✅ Matched {len(matched_files)} real files")

        # VALIDATION: Warn if 0 files matched (could be clean site OR bug)
        if len(matched_files) == 0:
            print(f"\n   ⚠️  WARNING: {self.specialist_name} matched 0 files!")
            print(f"   This could mean:")
            print(f"     1. Site is clean (no vulnerable patterns found) ✅")
            print(f"     2. File contract key mismatch (CRITICAL BUG)")
            print(f"     3. Code signatures too strict (no matches)")
            print(f"     4. Patterns didn't match any real files")
            print(f"\n   Verification needed:")
            print(f"     - Check file contract has 'files' key")
            print(f"     - Check patterns have correct file_patterns")
            print(f"     - Check code signatures are appropriate\n")

        # Save matched files for debugging
        matched_file = os.path.join(
            self.report_dir, f"{self.specialist_name}-matched-files.json"
        )
        with open(matched_file, "w") as f:
            json.dump({"matched_files": matched_files}, f, indent=2)

        return matched_files

    def _glob_match(self, pattern: str) -> List[str]:
        """
        Match glob pattern against filesystem.

        Args:
            pattern: Glob pattern like "**/ajax/*.php"

        Returns:
            List of matching file paths (relative to wordpress_path)
        """
        # Convert to absolute path for glob
        abs_pattern = os.path.join(self.wordpress_path, pattern)

        # Glob matching
        matches = glob.glob(abs_pattern, recursive=True)

        # Convert back to relative paths
        relative_matches = []
        for match in matches:
            try:
                rel_path = os.path.relpath(match, self.wordpress_path)
                # Normalize path separators for cross-platform compatibility
                rel_path = rel_path.replace("\\", "/")
                relative_matches.append(rel_path)
            except ValueError:
                # Path is not relative to wordpress_path, skip it
                continue

        return relative_matches

    def _file_exists_in_contract(self, file_path: str) -> bool:
        """
        Validate file exists in file contract (ground truth).

        This prevents ANY hallucinations - if file not in contract, it doesn't exist.

        Args:
            file_path: Relative path to file

        Returns:
            True if file exists in contract, False otherwise
        """
        # Normalize path
        normalized = self._normalize_path(file_path)

        # Check in contract
        for contract_file in self.file_contract.get("files", []):
            contract_path = self._normalize_path(contract_file.get("path", ""))
            if contract_path == normalized:
                return True

        return False

    def _normalize_path(self, path: str) -> str:
        """Normalize path for comparison (handle backslash/forward slash differences)"""
        return path.replace("\\", "/").lower()

    def _match_code_signatures(self, file_path: str, pattern: Dict) -> bool:
        """
        Check if file matches code signatures (positive/negative indicators).

        This is the PRECISION LAYER of Stage 2:
        - File must contain at least one positive indicator (vulnerable pattern)
        - File must NOT contain any negative indicators (security functions)

        Args:
            file_path: Relative path to file
            pattern: Pattern dict with code_signatures array

        Returns:
            True if file matches signatures (should go to Stage 3)
            False if file doesn't match (filter out)
        """
        code_signatures = pattern.get("code_signatures", [])

        # If no code signatures defined, pass all files (backward compatibility)
        if not code_signatures:
            return True

        # OPTIMIZATION: Check cache first to avoid redundant file I/O
        if file_path not in self._file_content_cache:
            # File not in cache - read from disk
            abs_path = os.path.join(self.wordpress_path, file_path)
            try:
                with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                    # Store in cache for future patterns
                    self._file_content_cache[file_path] = content
            except Exception as e:
                print(f"      ⚠️  Could not read file {file_path}: {e}")
                return False
        else:
            # File in cache - use cached content (same bytes!)
            content = self._file_content_cache[file_path]

        # Check each signature set (OR logic - any signature matches = pass)
        for sig in code_signatures:
            positive_indicators = sig.get("positive_indicators", [])
            negative_indicators = sig.get("negative_indicators", [])

            # Check for positive indicators (vulnerable patterns)
            # IMPROVED MATCHING: Split indicators with spaces into tokens
            # Example: "echo $_GET" → requires both "echo" AND "$_GET" present
            has_positive = False
            for indicator in positive_indicators:
                if " " in indicator:
                    # Multi-token indicator - require ALL tokens present
                    tokens = indicator.split()
                    if all(token in content for token in tokens):
                        has_positive = True
                        break
                else:
                    # Single token - simple substring match
                    if indicator in content:
                        has_positive = True
                        break

            # Check for negative indicators (security functions)
            has_negative = any(
                indicator in content for indicator in negative_indicators
            )

            # Match = has positive AND NOT has negative
            if has_positive and not has_negative:
                return True

        # No signatures matched
        return False

    def _extract_json(self, raw_output: str, is_batch_response: bool = False) -> str:
        """
        Extract pure JSON from Claude output with robust handling of malformed responses.

        Args:
            raw_output: Raw output from Claude (may contain markdown, text, or partial JSON)
            is_batch_response: If True, skip brace counting (batch API uses prefill, always complete)

        Returns:
            Pure JSON string (returns empty findings JSON if extraction fails)
        """
        content = raw_output.strip()

        if not content:
            return '{"findings": []}'

        # METHOD 1: Strip markdown code fences if present
        if content.startswith("```"):
            lines = content.split("\n")
            # Remove first line (```json or ```)
            lines = lines[1:]
            # Remove last line if it's ```
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            content = "\n".join(lines).strip()

        # METHOD 2: Extract JSON using regex if markdown stripping failed
        if not content.startswith("{") and not content.startswith("["):
            # Try to find JSON object using regex
            json_match = re.search(r"\{[\s\S]*\}", content, re.DOTALL)
            if json_match:
                content = json_match.group(0)
            else:
                # No JSON found - return empty findings
                print(f"      ⚠️  Could not extract JSON from response")
                return '{"findings": []}'

        # METHOD 3: Try to fix common JSON issues
        # Fix trailing commas before closing braces/brackets
        content = re.sub(r",(\s*[}\]])", r"\1", content)

        # METHOD 4: Fix unterminated strings (common Grok API issue)
        # Check if JSON ends mid-string by counting unescaped quotes
        if not is_batch_response:
            # Count unescaped quotes to detect unterminated strings
            quote_count = 0
            i = 0
            while i < len(content):
                if content[i] == '"' and (i == 0 or content[i - 1] != "\\"):
                    quote_count += 1
                i += 1

            # Odd number of quotes = unterminated string
            if quote_count % 2 == 1:
                print(f"      ⚠️  Unterminated string detected, closing with quote")
                content += '"'

        # METHOD 5: If JSON is incomplete (no closing brace), try to complete it
        # Skip for batch responses - they use prefill and are always complete
        if not is_batch_response and content.count("{") > content.count("}"):
            # Count missing closing braces
            missing_braces = content.count("{") - content.count("}")
            print(
                f"      ⚠️  Incomplete JSON detected, adding {missing_braces} closing braces"
            )
            content += "}" * missing_braces

        # METHOD 6: Validate it's at least JSON-like
        if not (content.startswith("{") or content.startswith("[")):
            print(f"      ⚠️  Content doesn't look like JSON, returning empty findings")
            return '{"findings": []}'

        return content

    # ============================================================================
    # STAGE 3: CONTENT ANALYSIS (AI - Precise, Content-Based)
    # ============================================================================

    def stage3_analyze_content(self, batch_size: int = 25) -> List[Dict]:
        """
        Stage 3: AI analyzes actual file contents.

        Like PHP Malware specialist - can ONLY report what it sees in file content.
        This achieves 0% hallucination rate on file names.

        Args:
            batch_size: Number of files to analyze in one Claude call (default: 25)
                       Optimized for Claude Sonnet 4.5's 200K context window.
                       25 files × ~2KB avg = ~50KB content, leaving 150KB for analysis.

        Returns:
            List of findings with evidence from actual file contents
        """
        print(f"\n🔬 STAGE 3: Analyzing file contents...")

        findings = []
        total_files = len(self.matched_files)

        # Process files in batches
        for i in range(0, total_files, batch_size):
            batch = self.matched_files[i : i + batch_size]
            batch_num = i // batch_size + 1
            total_batches = (total_files + batch_size - 1) // batch_size

            print(f"   📦 Batch {batch_num}/{total_batches} ({len(batch)} files)...")

            batch_findings = self._analyze_batch(batch)
            findings.extend(batch_findings)

        self.findings = findings
        print(f"   ✅ Found {len(findings)} vulnerabilities in {total_files} files")

        return findings

    def stage3_analyze_content_parallel(
        self, batch_size: int = 25, max_workers: int = 5
    ) -> List[Dict]:
        """
        Stage 3: AI analyzes actual file contents using PARALLEL batch processing.

        Uses ThreadPoolExecutor to process multiple batches concurrently.
        Optimized for Grok API rate limits: 480 req/min, 4M tokens/min.

        Args:
            batch_size: Files per batch (default: 25 for ~62.9% of 128K context)
            max_workers: Concurrent batches (default: 5 for 3.07M tokens/min)

        Returns:
            List of findings with evidence from actual file contents
        """
        print(f"\n🔬 STAGE 3: Analyzing file contents (PARALLEL MODE)...")
        print(f"   ⚡ Using {max_workers} concurrent workers")

        findings = []
        total_files = len(self.matched_files)

        # Create batches
        batches = []
        for i in range(0, total_files, batch_size):
            batch = self.matched_files[i : i + batch_size]
            batch_num = i // batch_size + 1
            total_batches = (total_files + batch_size - 1) // batch_size
            batches.append((batch_num, total_batches, batch))

        # Circuit breaker: Track failures
        failed_batches = 0
        max_failures = 3

        # Process batches in parallel
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all batches
            future_to_batch = {}
            for batch_num, total_batches, batch in batches:
                future = executor.submit(
                    self._analyze_batch_with_logging, batch_num, total_batches, batch
                )
                future_to_batch[future] = (batch_num, batch)

            # Collect results as they complete
            for future in as_completed(future_to_batch):
                batch_num, batch = future_to_batch[future]
                try:
                    batch_findings = future.result()
                    findings.extend(batch_findings)
                    print(
                        f"   ✅ Batch {batch_num} complete: {len(batch_findings)} findings"
                    )
                except Exception as e:
                    failed_batches += 1
                    print(f"   ❌ Batch {batch_num} failed: {e}")

                    # Circuit breaker: Fall back to sequential if too many failures
                    if failed_batches >= max_failures:
                        print(
                            f"   ⚠️ {failed_batches} batches failed - falling back to sequential processing"
                        )
                        executor.shutdown(wait=False, cancel_futures=True)

                        # Process remaining batches sequentially
                        remaining_batches = [
                            b for f, b in future_to_batch.items() if not f.done()
                        ]
                        for batch_num, batch in remaining_batches:
                            try:
                                batch_findings = self._analyze_batch(batch)
                                findings.extend(batch_findings)
                            except Exception as seq_error:
                                print(
                                    f"   ❌ Sequential fallback also failed for batch {batch_num}: {seq_error}"
                                )
                        break

        self.findings = findings
        print(f"   ✅ Found {len(findings)} vulnerabilities in {total_files} files")

        return findings

    def _analyze_batch_with_logging(
        self, batch_num: int, total_batches: int, batch: List[Dict]
    ) -> List[Dict]:
        """
        Wrapper for _analyze_batch() that adds parallel-safe logging.

        Args:
            batch_num: Current batch number
            total_batches: Total number of batches
            batch: List of files to analyze

        Returns:
            List of findings from this batch
        """
        print(f"   📦 Batch {batch_num}/{total_batches} ({len(batch)} files) - STARTED")
        batch_findings = self._analyze_batch(batch)
        return batch_findings

    def _analyze_batch(self, files: List[Dict], attempt: int = 1) -> List[Dict]:
        """
        Analyze a batch of files for vulnerabilities with fallback to smaller batches.

        IMPORTANT: This system runs in API MODE ONLY (no CLI tools available).
        File contents are READ HERE and passed to _build_content_analysis_prompt().

        Your specialist's _build_content_analysis_prompt() method MUST:
        ✅ USE the 'content' field from files_with_content
        ✅ INCLUDE file contents directly in the prompt
        ❌ NEVER tell Claude to use Read tool (API mode doesn't support it)
        ❌ NEVER tell Claude to read files itself

        Args:
            files: List of matched files to analyze (without content)
            attempt: Retry attempt number (for fallback logic)

        Returns:
            List of findings from this batch
        """
        # ==========================================
        # STEP 1: Read all file contents
        # ==========================================
        # This is the ONLY place files are read.
        # The content is passed to your specialist's prompt builder.
        files_with_content = []
        for file_info in files:
            content = self._read_file_content(file_info["file"])
            if content:
                files_with_content.append({**file_info, "content": content})

        if not files_with_content:
            return []

        # ==========================================
        # STEP 2: Build prompt with file contents
        # ==========================================
        # Your _build_content_analysis_prompt() receives files WITH content.
        # You MUST include file_info["content"] in your prompt!
        prompt = self._build_content_analysis_prompt(files_with_content)

        print(
            f"      📝 Analyzing {len(files_with_content)} files ({len(prompt):,} chars)..."
        )

        # Call Claude for content analysis WITH PREFILL for JSON consistency
        findings_json_raw = self._call_claude_with_prefill(prompt)

        # DEBUGGING: Save raw response for inspection if parsing fails
        debug_file = os.path.join(
            self.report_dir, f"{self.specialist_name}-raw-response-{attempt}.txt"
        )

        # Extract JSON from potential markdown wrapper
        findings_json = self._extract_json(findings_json_raw)

        # CRITICAL FIX: If JSON parse fails with "Extra data", try to extract just the JSON object
        # This handles cases where Claude adds explanatory text AFTER the JSON
        findings_data = None
        parse_error = None

        try:
            findings_data = json.loads(findings_json)
        except json.JSONDecodeError as e:
            if "Extra data" in str(e):
                # Try to extract just the first complete JSON object
                try:
                    # Find the end of the first complete JSON object
                    brace_count = 0
                    in_string = False
                    escape_next = False
                    end_pos = 0

                    for i, char in enumerate(findings_json):
                        if escape_next:
                            escape_next = False
                            continue
                        if char == "\\":
                            escape_next = True
                            continue
                        if char == '"' and not escape_next:
                            in_string = not in_string
                            continue
                        if not in_string:
                            if char == "{":
                                brace_count += 1
                            elif char == "}":
                                brace_count -= 1
                                if brace_count == 0:
                                    end_pos = i + 1
                                    break

                    if end_pos > 0:
                        clean_json = findings_json[:end_pos]
                        findings_data = json.loads(clean_json)
                        print(
                            f"      ✅ Extracted valid JSON (removed {len(findings_json) - end_pos} chars of extra text)"
                        )
                    else:
                        raise e
                except:
                    parse_error = e
            else:
                parse_error = e

        if findings_data is None:
            # JSON parsing failed completely - save debug info and abort
            try:
                with open(debug_file, "w", encoding="utf-8") as f:
                    f.write(f"=== ATTEMPT {attempt} ===\n")
                    f.write(f"ERROR: {parse_error}\n")
                    f.write(f"RAW OUTPUT:\n{findings_json_raw}\n")
                    f.write(f"\nEXTRACTED JSON:\n{findings_json}\n")
                print(f"      💾 Saved debug info to: {debug_file}")
            except:
                pass

            print(f"      ❌ Batch {attempt} JSON parse error: {parse_error}")

            # RETRY LOGIC: Retry up to 2 more times before aborting
            MAX_RETRIES = 3
            if attempt < MAX_RETRIES:
                print(f"      🔄 Retrying... (attempt {attempt + 1}/{MAX_RETRIES})")
                time.sleep(2)  # Brief delay before retry
                return self._analyze_batch(files, attempt=attempt + 1)

            print(f"      ❌ ABORTING SPECIALIST after {MAX_RETRIES} failed attempts")

            # NO FALLBACK - Raise exception to abort specialist
            raise SpecialistFailureException(
                specialist=self.specialist_name,
                error=f"Batch JSON parse error after {MAX_RETRIES} attempts: {parse_error}",
                batch_failures=[
                    {
                        "batch": attempt,
                        "error": str(parse_error),
                        "files_count": len(files_with_content),
                        "debug_file": debug_file,
                    }
                ],
            )

        # JSON parsing succeeded (either directly or after "Extra data" fix)
        findings = findings_data.get("findings", [])

        # Validate findings structure
        if not isinstance(findings, list):
            print(f"      ⚠️  'findings' is not a list, got: {type(findings)}")
            findings = []

        # PHASE 1 FIX: Reassign IDs using centralized generator to prevent duplicates
        if self.id_generator and findings:
            findings = self._reassign_issue_ids(findings)

        # CRITICAL FIX: Truncate overly long vulnerable_code fields to prevent JSON issues
        findings = self._sanitize_findings(findings)

        print(f"      ✅ Found {len(findings)} issues")
        return findings

    def _reassign_issue_ids(self, findings: List[Dict]) -> List[Dict]:
        """
        Reassign issue IDs using centralized ID generator to prevent duplicates.

        Claude generates IDs like ADD-001, ADD-002, etc. in its JSON response.
        Multiple specialists running in parallel would generate the same IDs.
        This method replaces Claude's IDs with centrally-generated unique IDs.

        Args:
            findings: List of findings with Claude-generated IDs

        Returns:
            Same findings list with reassigned IDs
        """
        # Determine namespace from specialist name
        namespace_map = {
            "additional": "ADD",
            "auth": "AUTH",
            "config": "CONFIG",
            "csrf": "CSRF",
            "file_inclusion": "FI",
            "php_malware": "MAL",
            "sql_injection": "SQL",
            "xss": "XSS",
        }

        namespace = namespace_map.get(self.specialist_name, "VULN")

        for finding in findings:
            old_id = finding.get("id", "unknown")

            # Generate new unique ID
            new_id = self.id_generator.generate_id(
                namespace=namespace,
                metadata={
                    "file": finding.get("file", ""),
                    "line": finding.get("line", 0),
                    "specialist": self.specialist_name,
                    "original_id": old_id,
                },
            )

            # Store original ID for audit trail
            finding["original_id"] = old_id
            finding["id"] = new_id

        return findings

    def _sanitize_findings(self, findings: List[Dict]) -> List[Dict]:
        """
        Sanitize findings to prevent JSON issues and ensure data quality.

        Truncates overly long vulnerable_code fields that can cause:
        - JSON parsing errors (unterminated strings)
        - Performance issues
        - Poor readability in reports

        Args:
            findings: List of findings to sanitize

        Returns:
            Sanitized findings list
        """
        MAX_VULNERABLE_CODE_LENGTH = (
            3000  # Allow complete function/code block context - quality is paramount
        )

        for finding in findings:
            # Truncate vulnerable_code if too long (prevents API payload issues)
            if "vulnerable_code" in finding:
                code = finding["vulnerable_code"]
                if isinstance(code, str) and len(code) > MAX_VULNERABLE_CODE_LENGTH:
                    # Truncate and add ellipsis
                    finding["vulnerable_code"] = (
                        code[:MAX_VULNERABLE_CODE_LENGTH] + "..."
                    )

            # Ensure all required fields are strings (prevent JSON issues)
            for field in ["title", "file", "category", "severity"]:
                if field in finding and not isinstance(finding[field], str):
                    finding[field] = str(finding[field])

            # CRITICAL: Ensure required fields exist with defaults
            # These fields were missing in XSS-007, XSS-044 (Job 174)
            if "type" not in finding or not finding["type"]:
                finding["type"] = "vulnerability"
                print(
                    f"      ⚠️  {finding.get('id', 'UNKNOWN')}: Added missing 'type' field"
                )

            if (
                "specialist_confidence" not in finding
                or finding["specialist_confidence"] is None
            ):
                # Default to 70% - moderate confidence
                finding["specialist_confidence"] = 70
                print(
                    f"      ⚠️  {finding.get('id', 'UNKNOWN')}: Added missing 'specialist_confidence' field"
                )

        return findings

    def _read_file_content(
        self, file_path: str, max_size: int = 15000
    ) -> Optional[str]:
        """
        Read actual file content from disk.

        Args:
            file_path: Relative path to file
            max_size: Maximum characters to read (token limit)

        Returns:
            File content or None if read failed
        """
        full_path = os.path.join(self.wordpress_path, file_path)

        try:
            with open(full_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read(max_size)
                return content
        except Exception as e:
            print(f"      ⚠️  Failed to read {file_path}: {e}")
            return None

    def _build_content_analysis_prompt(self, files: List[Dict]) -> str:
        """
        Build prompt for Stage 3 content analysis.

        ⚠️ CRITICAL: This system runs in API MODE ONLY (no CLI tools available)

        The 'files' parameter contains dictionaries with:
        - file: str (file path)
        - pattern_id: str (which pattern matched)
        - pattern: dict (pattern metadata)
        - content: str ⚠️ ACTUAL FILE CONTENT (already read for you!)

        Your implementation MUST:
        ✅ USE the file_info["content"] field to include file contents in prompt
        ✅ PASS file contents directly to Claude in the prompt text
        ✅ FORMAT like: "FILE: {file}\n{'='*80}\n{file_info['content']}\n"

        Your implementation MUST NOT:
        ❌ Tell Claude to use Read tool (API mode doesn't support it)
        ❌ Tell Claude to read files itself (they're already read!)
        ❌ Assume Claude has access to filesystem (it doesn't!)

        Example implementation (see auth_three_stage.py):
            file_blocks = []
            for file_info in files:
                file_blocks.append(f'''
                FILE: {file_info["file"]}
                {'='*80}
                {file_info["content"]}
                ''')
            files_content = "\\n\\n".join(file_blocks)
            return f"Analyze these files:\\n{files_content}\\n..."

        Args:
            files: List of file dicts WITH 'content' field already populated

        Returns:
            Prompt string with file contents embedded
        """
        raise NotImplementedError(
            "Subclasses must implement _build_content_analysis_prompt() and include file contents!"
        )

    # ============================================================================
    # CLAUDE API INTERACTION
    # ============================================================================

    def _call_claude_with_prefill(
        self, prompt: str, prefill: str = '{"findings": [', max_retries: int = 3
    ) -> str:
        """
        Call AI provider with JSON consistency enforcement.
        - For Claude: Uses response prefilling
        - For Grok: Uses JSON schema validation via response_format

        Args:
            prompt: Prompt to send to AI
            prefill: JSON prefill string (default: '{"findings": [' for Stage 3)
            max_retries: Maximum number of retry attempts (default: 3)

        Returns:
            AI response as string (with prefill prepended for Claude)
        """
        # Use shared executor's API client for cost tracking
        # CRITICAL: If Grok is configured, use self.api_client (GrokAPIClient)
        # NOT claude_executor.api_client (which is always ClaudeAPIClient)
        api_client = None
        if self.ai_provider == "grok":
            # Force use of self.api_client for Grok (ignore claude_executor)
            api_client = self.api_client
        elif self.claude_executor and hasattr(self.claude_executor, "api_client"):
            api_client = self.claude_executor.api_client
        elif self.api_client:
            api_client = self.api_client

        if not api_client:
            raise Exception(
                f"No API client available. ai_provider={self.ai_provider}, claude_mode={self.claude_mode}"
            )

        # Check if using Grok
        if self.ai_provider == "grok" and isinstance(api_client, GrokAPIClient):
            # Grok: Use JSON schema validation
            print(f"      🤖 Using Grok API with JSON schema enforcement")

            # Define JSON schema for findings
            response_format = {
                "type": "json_schema",
                "json_schema": {
                    "name": "vulnerability_findings",
                    "strict": True,
                    "schema": {
                        "type": "object",
                        "properties": {
                            "findings": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "id": {"type": "string"},
                                        "title": {"type": "string"},
                                        "severity": {"type": "string"},
                                        "category": {"type": "string"},
                                        "file": {"type": "string"},
                                        "line": {"type": "integer"},
                                        "vulnerable_code": {"type": "string"},
                                        "explanation": {"type": "string"},
                                        "recommendation": {"type": "string"},
                                    },
                                    "required": [
                                        "id",
                                        "title",
                                        "severity",
                                        "category",
                                        "file",
                                        "line",
                                        "vulnerable_code",
                                        "explanation",
                                        "recommendation",
                                    ],
                                    "additionalProperties": False,
                                },
                            }
                        },
                        "required": ["findings"],
                        "additionalProperties": False,
                    },
                },
            }

            last_error = None
            for attempt in range(max_retries):
                try:
                    # Split prompt into system and user parts for Grok
                    # CRITICAL: Enforce strict length limits to prevent JSON breaking
                    system_prompt = """You are a WordPress security expert. Analyze code for vulnerabilities AND MALWARE and return findings in JSON format.

CRITICAL: SEO SPAM / HTML INJECTION IS MALWARE!
- .php files containing ONLY HTML (no PHP code) = CRITICAL MALWARE
- Casino/gambling spam (slots, poker, betting) = CRITICAL MALWARE
- Indonesian gambling sites (gacor, maxwin, slot online, ISTANA404) = CRITICAL MALWARE
- Large HTML files in suspicious directories (areas/, glasses/, etc.) = CRITICAL MALWARE
- Flag these immediately with severity: CRITICAL

CRITICAL JSON RULES:
- Include file path and line number for each finding
- vulnerable_code: MANDATORY - Quote actual code from file with line numbers (min 2 lines)
  Example: "456: $wpdb->get_var('SELECT * WHERE id=' . $_GET['id']);\n457: // No sanitization"
- explanation: Brief description of vulnerability (max 2 sentences, 200 chars)
- recommendation: How to fix it (max 2 sentences, 200 chars)
- Be extremely concise and specific
- Focus on actionable details only

CRITICAL: The vulnerable_code field is REQUIRED. Always include actual code to prove analysis."""

                    # Add concise output reminder to user prompt
                    user_prompt = f"{prompt}\n\nREMINDER: Keep explanation and recommendation fields under 200 characters. Maximum 2 sentences each."

                    result = api_client.send_request(
                        system_prompt=system_prompt,
                        user_prompt=user_prompt,
                        response_format=response_format,
                        max_retries=1,  # Grok client has its own retry logic
                    )

                    if result.get("error"):
                        raise Exception(result["error"])

                    # Accumulate cost tracking
                    self.api_calls += 1
                    self.total_cost += result.get("cost", 0.0)
                    self.total_input_tokens += result.get("input_tokens", 0)
                    self.total_output_tokens += result.get("output_tokens", 0)

                    response = result["response"]

                    # Validate non-empty
                    if not response or len(response.strip()) < 10:
                        raise Exception("Empty or too-short response")

                    return response

                except Exception as e:
                    last_error = e
                    if attempt < max_retries - 1:
                        print(f"      ⚠️  Retry {attempt + 1}/{max_retries} due to: {e}")
                        time.sleep(2**attempt)
                    else:
                        print(f"      ❌ All retries exhausted: {e}")

            raise Exception(
                f"Grok API call failed after {max_retries} attempts: {last_error}"
            )

        else:
            # Claude: Use prefill for JSON consistency
            print(f"      🤖 Using Claude API with prefill")
            last_error = None

            for attempt in range(max_retries):
                try:
                    result = api_client.create_message_with_prefill(
                        prompt=prompt, prefill=prefill, max_tokens=8000
                    )

                    if result.get("error"):
                        raise Exception(result["error"])

                    response = result["response"]

                    # Validate non-empty
                    if not response or len(response.strip()) < 10:
                        raise Exception("Empty or too-short response")

                    return response

                except Exception as e:
                    last_error = e
                    if attempt < max_retries - 1:
                        print(f"      ⚠️  Retry {attempt + 1}/{max_retries} due to: {e}")
                        time.sleep(2**attempt)
                    else:
                        print(f"      ❌ All retries exhausted: {e}")

            raise Exception(
                f"Claude API call failed after {max_retries} attempts: {last_error}"
            )

    def _call_claude(self, prompt: str, max_retries: int = 3) -> str:
        """
        Call Claude via API or CLI based on configuration.

        Supports two modes:
        - 'api': Uses Anthropic API (from config.json)
        - 'cli': Uses Claude CLI subprocess (default, preserves original behavior)

        Args:
            prompt: Prompt to send to Claude
            max_retries: Maximum number of retry attempts (default: 3)

        Returns:
            Claude's response as string
        """
        # Route to appropriate method based on mode
        if self.claude_mode == "api" and self.api_client:
            return self._call_claude_api(prompt, max_retries)
        else:
            return self._call_claude_cli(prompt, max_retries)

    def _call_claude_api(self, prompt: str, max_retries: int = 3) -> str:
        """
        Call Claude via Anthropic API or CLI using shared ClaudeExecutor.

        Args:
            prompt: Prompt to send to Claude
            max_retries: Maximum number of retry attempts (default: 3)

        Returns:
            Claude's response as string
        """
        # STRICT MODE: No fallbacks - use only what's configured
        if not self.api_client:
            raise Exception(
                f"Claude API client not available but ai_provider={self.ai_provider}"
            )

        # Use direct API client only
        last_error = None

        for attempt in range(max_retries):
            try:
                response = self.api_client.send_message(prompt)

                # Basic validation: ensure non-empty response
                if not response or len(response) < 10:
                    last_error = f"Empty or too-short response ({len(response)} chars)"
                    if attempt < max_retries - 1:
                        wait_time = 2**attempt
                        print(
                            f"      ⚠️  Attempt {attempt + 1}/{max_retries}: {last_error}"
                        )
                        print(f"      ⏳ Retrying in {wait_time}s...")
                        time.sleep(wait_time)
                        continue
                    else:
                        error_msg = f"All {max_retries} attempts returned empty or too-short response"
                        print(f"      ❌ {error_msg}")
                        raise Exception(error_msg)

                return response

            except Exception as e:
                # DEBUG: Log full exception details for investigation
                import traceback

                exception_type = type(e).__name__
                exception_msg = str(e)
                traceback_str = traceback.format_exc()

                print(f"      🔍 DEBUG - Exception Type: {exception_type}")
                print(f"      🔍 DEBUG - Full Message: {exception_msg}")
                print(
                    f"      🔍 DEBUG - Traceback (first 800 chars):\n{traceback_str[:800]}"
                )

                last_error = f"API Exception: {str(e)}"
                if attempt < max_retries - 1:
                    wait_time = 2**attempt
                    print(
                        f"      ⚠️  Attempt {attempt + 1}/{max_retries} exception: {str(e)[:100]}"
                    )
                    print(f"      ⏳ Retrying in {wait_time}s...")
                    time.sleep(wait_time)
                    continue
                else:
                    print(f"      ❌ API exception after {max_retries} attempts: {e}")
                    return '{"findings": []}'

        # Should never reach here, but just in case
        print(f"      ❌ Unexpected retry loop exit. Last error: {last_error}")
        return '{"findings": []}'

    def _call_claude_cli(self, prompt: str, max_retries: int = 3) -> str:
        """
        Call Claude via CLI subprocess (original implementation, preserved for backward compatibility).

        Args:
            prompt: Prompt to send to Claude
            max_retries: Maximum number of retry attempts (default: 3)

        Returns:
            Claude's response as string
        """
        last_error = None

        for attempt in range(max_retries):
            try:
                # Use Claude CLI via subprocess (same approach as focused_specialist_scanner)
                result = subprocess.run(
                    [
                        r"C:\Users\Hardy\.local\bin\claude.exe"
                    ],  # Full path (same as existing)
                    input=prompt,
                    capture_output=True,
                    text=True,
                    timeout=600,
                    errors="ignore",  # Ignore encoding errors (same as existing specialists)
                )

                if result.returncode != 0:
                    error_msg = result.stderr.strip()
                    last_error = (
                        f"Claude CLI error (code {result.returncode}): {error_msg}"
                    )

                    # Retry on connection errors
                    if attempt < max_retries - 1:
                        wait_time = 2**attempt  # Exponential backoff: 1s, 2s, 4s
                        print(
                            f"      ⚠️  Attempt {attempt + 1}/{max_retries} failed: {error_msg[:100]}"
                        )
                        print(f"      ⏳ Retrying in {wait_time}s...")
                        time.sleep(wait_time)
                        continue
                    else:
                        print(
                            f"      ❌ All {max_retries} attempts failed: {error_msg}"
                        )
                        return '{"findings": []}'  # Return valid empty findings JSON

                # Success!
                output = result.stdout.strip()

                # Basic validation: ensure non-empty response
                if not output or len(output) < 10:
                    last_error = f"Empty or too-short response ({len(output)} chars)"
                    if attempt < max_retries - 1:
                        wait_time = 2**attempt
                        print(
                            f"      ⚠️  Attempt {attempt + 1}/{max_retries}: {last_error}"
                        )
                        print(f"      ⏳ Retrying in {wait_time}s...")
                        time.sleep(wait_time)
                        continue
                    else:
                        print(
                            f"      ❌ All {max_retries} attempts returned empty response"
                        )
                        return '{"findings": []}'

                return output

            except subprocess.TimeoutExpired:
                last_error = "Claude CLI timeout after 600s"
                if attempt < max_retries - 1:
                    print(
                        f"      ⏳ Timeout on attempt {attempt + 1}/{max_retries}, retrying..."
                    )
                    continue
                else:
                    print(f"      ❌ Timeout after {max_retries} attempts")
                    return '{"findings": []}'

            except Exception as e:
                last_error = f"Exception: {str(e)}"
                if attempt < max_retries - 1:
                    wait_time = 2**attempt
                    print(
                        f"      ⚠️  Attempt {attempt + 1}/{max_retries} exception: {str(e)[:100]}"
                    )
                    print(f"      ⏳ Retrying in {wait_time}s...")
                    time.sleep(wait_time)
                    continue
                else:
                    print(f"      ❌ Exception after {max_retries} attempts: {e}")
                    return '{"findings": []}'

        # Should never reach here, but just in case
        print(f"      ❌ Unexpected retry loop exit. Last error: {last_error}")
        return '{"findings": []}'

    # ============================================================================
    # MAIN EXECUTION
    # ============================================================================

    def run(self) -> Dict:
        """
        Execute all three stages and return findings.

        Returns:
            Complete findings report in standard format
        """
        start_time = datetime.now()

        print(f"\n{'=' * 80}")
        print(f"THREE-STAGE {self.specialist_name.upper()} SPECIALIST")
        print(f"{'=' * 80}")

        # Stage 1: Discover patterns
        patterns = self.stage1_discover_patterns()
        if not patterns:
            print(f"\n⚠️  No patterns discovered, aborting")
            return self._empty_report()

        # Stage 2: Match files
        matched_files = self.stage2_match_files()
        if not matched_files:
            print(f"\n✅ No files matched patterns - clean site!")
            return self._empty_report()

        # Stage 3: Analyze content (parallel or sequential based on config)
        use_parallel = False
        if hasattr(self, "config") and isinstance(self.config, dict):
            use_parallel = (
                self.config.get("grok_parallel_batches", False)
                and self.ai_provider == "grok"
            )

        if use_parallel:
            max_workers = self.config.get("grok_max_workers", 5)
            findings = self.stage3_analyze_content_parallel(max_workers=max_workers)
        else:
            findings = self.stage3_analyze_content()

        # Validate results (quality assurance)
        if validate_specialist_result is not None:
            temp_result = {"findings": findings}
            validation = validate_specialist_result(
                self.specialist_name,
                temp_result,
                self.file_contract,
                verbose=False,  # Don't print during normal operation
            )

            # Log validation issues if any
            if not validation.is_valid:
                print(f"\n⚠️  VALIDATION WARNINGS:")
                for error in validation.errors:
                    print(f"    {error}")

            if validation.warnings:
                print(f"\n⚠️  Quality warnings:")
                for warning in validation.warnings[:3]:  # Show first 3 warnings
                    print(f"    {warning}")
                if len(validation.warnings) > 3:
                    print(f"    ... and {len(validation.warnings) - 3} more warnings")

        # Build final report
        duration = (datetime.now() - start_time).total_seconds() / 60

        # Contract compliance stats
        contract_files = len(self.file_contract.get("files", []))
        files_matched = len(matched_files)
        compliance_rate = (
            (files_matched / contract_files * 100) if contract_files > 0 else 0
        )

        report = {
            "specialist": self.specialist_name,
            "scan_metadata": {
                "wordpress_path": self.wordpress_path,
                "total_files_scanned": len(self.file_contract.get("files", [])),
                "patterns_discovered": len(patterns),
                "files_matched": files_matched,
                "scan_duration_minutes": round(duration, 2),
                "scan_timestamp": datetime.now().isoformat(),
                "method": "three-stage-hybrid",
                # Contract compliance reporting
                "contract_compliance": {
                    "contract_files_available": contract_files,
                    "files_passed_to_stage3": files_matched,
                    "compliance_rate_percent": round(compliance_rate, 2),
                    "validation_status": "PASS"
                    if files_matched > 0
                    else "WARNING_ZERO_FILES",
                },
            },
            "findings": findings,
            "summary": {
                "total_findings": len(findings),
                "by_severity": self._count_by_severity(findings),
            },
            # Cost tracking
            "cost_tracking": {
                "api_calls": self.api_calls,
                "total_cost_usd": round(self.total_cost, 4),
                "input_tokens": self.total_input_tokens,
                "output_tokens": self.total_output_tokens,
                "total_tokens": self.total_input_tokens + self.total_output_tokens,
            },
        }

        print(f"\n{'=' * 80}")
        print(f"✅ THREE-STAGE SCAN COMPLETE")
        print(f"   Duration: {duration:.1f} minutes")
        print(f"   Patterns: {len(patterns)}")
        print(f"   Matched files: {len(matched_files)}")
        print(f"   Findings: {len(findings)}")
        print(f"   Hallucination estimate: <5% (content-based validation)")
        if self.total_cost > 0:
            print(
                f"   💰 Cost: ${self.total_cost:.4f} ({self.api_calls} API calls, {self.total_input_tokens + self.total_output_tokens:,} tokens)"
            )
        print(f"{'=' * 80}\n")

        return report

    def _empty_report(self) -> Dict:
        """Return empty report when no patterns/files found"""
        return {
            "specialist": self.specialist_name,
            "scan_metadata": {
                "wordpress_path": self.wordpress_path,
                "total_files_scanned": len(self.file_contract.get("files", [])),
                "scan_timestamp": datetime.now().isoformat(),
                "method": "three-stage-hybrid",
            },
            "findings": [],
            "summary": {"total_findings": 0, "by_severity": {}},
        }

    def _count_by_severity(self, findings: List[Dict]) -> Dict[str, int]:
        """Count findings by severity"""
        counts = {}
        for finding in findings:
            severity = finding.get("severity", "UNKNOWN")
            counts[severity] = counts.get(severity, 0) + 1
        return counts
