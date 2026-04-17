#!/usr/bin/env python3
"""
THREE-STAGE SPECIALIST WITH BATCH API SUPPORT
==============================================
Extends three_stage_specialist_base.py with Claude Batch API for cost savings.

Key Changes:
- Stage 3 uses Batch API instead of sequential API calls
- 50% cost reduction on all tokens
- Stacks with prompt caching for 70-75% total savings
- Processing time: <1 hour (acceptable for security audits)

Cost Comparison (234 batches):
- Standard API: $20-25
- Batch API: $10-12.50 (50% OFF)
- Batch + Caching: $7-9 (65-70% OFF)

Trade-offs:
✅ 50% cost reduction with zero quality loss
✅ Stacks with prompt caching
✅ Perfect for non-time-critical audits
❌ Slower (results in ~1 hour vs real-time)
❌ Requires refactoring
"""

import json
import os
import sys
import traceback
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

# Import batch API client
from claude_batch_api import ClaudeBatchAPI

# Import exception for fail-fast behavior
from specialist_exceptions import SpecialistFailureException

# Import base class
from three_stage_specialist_base import ThreeStageSpecialistBase


class ThreeStageSpecialistBatched(ThreeStageSpecialistBase):
    """
    Three-stage specialist with Batch API support for cost savings.

    Inherits all functionality from ThreeStageSpecialistBase but overrides
    Stage 3 to use Batch API instead of sequential API calls.

    Usage (same as base class):
        specialist = MySpecialist(...)
        report = specialist.run()

    Configuration:
        Set "use_batch_api": true in config.json to enable batch mode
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
        # Initialize base class
        super().__init__(
            specialist_name,
            wordpress_path,
            file_contract,
            report_dir,
            id_generator,
            claude_executor,
        )

        # Initialize batch API client if enabled
        self.batch_api = None
        self.use_batch_api = False

        try:
            config_path = Path(__file__).parent / "config.json"
            if config_path.exists():
                with open(config_path, "r") as f:
                    config = json.load(f)
                    self.use_batch_api = config.get("use_batch_api", False)

                    if self.use_batch_api:
                        print(
                            f"      💰 Batch API enabled - 50% cost savings on Stage 3"
                        )
                        self.batch_api = ClaudeBatchAPI(str(config_path))
        except Exception as e:
            print(f"      ⚠️  Batch API initialization failed: {e}")
            self.use_batch_api = False

    # ============================================================================
    # STAGE 3: CONTENT ANALYSIS WITH BATCH API
    # ============================================================================

    def stage3_analyze_content(self, batch_size: int = 25) -> List[Dict]:
        """
        Stage 3: AI analyzes actual file contents.

        This method routes to either:
        - Batch API (if use_batch_api=true) - 50% cost savings
        - Standard API (if use_batch_api=false) - Real-time results

        Args:
            batch_size: Number of files to analyze per batch request

        Returns:
            List of findings with evidence from actual file contents
        """
        if self.use_batch_api and self.batch_api:
            return self._stage3_analyze_batch_api(batch_size)
        else:
            # Fall back to standard sequential processing
            return super().stage3_analyze_content(batch_size)

    def _stage3_analyze_batch_api(self, batch_size: int = 25) -> List[Dict]:
        print(f"DEBUG_TRACE: Entering _stage3_analyze_batch_api")
        sys.stdout.flush()
        """
        Stage 3 using Batch API for cost-effective async processing.

        Process:
        1. Build all batch requests with unique custom_ids
        2. Submit to Batch API (single submission, 50% discount)
        3. Poll for completion (~1 hour)
        4. Process and merge results

        Args:
            batch_size: Files per batch request (default: 25)

        Returns:
            List of findings from all batches
        """
        print(f"\n🔬 STAGE 3 (BATCH API): Analyzing file contents...")
        print(f"   💰 Cost savings: 50% off standard API pricing")
        print(f"   ⏱️  Processing time: ~1 hour (async)")

        total_files = len(self.matched_files)
        if total_files == 0:
            return []

        # ==========================================
        # STEP 1: Build all batch requests
        # ==========================================
        batch_requests = []
        cached_context = None

        # Build cached context once (for prompt caching across all batches)
        cached_context = self._build_cached_context_for_batch()

        # DEBUG: Save cached context (system message) to verify it's correct
        cached_context_file = os.path.join(
            self.report_dir, f"debug_cached_context_{self.specialist_name}.txt"
        )
        with open(cached_context_file, "w", encoding="utf-8") as f:
            f.write("=== CACHED CONTEXT (SYSTEM MESSAGE) ===\n\n")
            f.write(cached_context)
            f.write("\n\n=== END ===")

        # Process files in batches, creating one request per batch
        for i in range(0, total_files, batch_size):
            batch = self.matched_files[i : i + batch_size]
            batch_num = i // batch_size + 1

            # Read file contents
            files_with_content = []
            for file_info in batch:
                content = self._read_file_content(file_info["file"])
                if content:
                    files_with_content.append({**file_info, "content": content})

            if not files_with_content:
                continue

            # Build prompt for this batch
            prompt = self._build_content_analysis_prompt(files_with_content)

            # DEBUG: Save ALL prompts to verify file content is included
            if not hasattr(self, "_debug_prompt_count"):
                self._debug_prompt_count = 0

            # Save all prompts (no limit) for comprehensive debugging
            if True:  # Always save
                debug_file = os.path.join(
                    self.report_dir,
                    f"debug_batch_prompt_{self.specialist_name}_{self._debug_prompt_count + 1}.txt",
                )
                with open(debug_file, "w", encoding="utf-8") as f:
                    f.write(
                        f"=== PROMPT SENT TO BATCH API ({self._debug_prompt_count + 1}) ===\n\n"
                    )
                    f.write(f"Batch: {batch_num}\n")
                    f.write(f"Files in batch: {len(files_with_content)}\n")
                    f.write(f"Prompt length: {len(prompt)} chars\n\n")
                    f.write(prompt[:10000])  # First 10,000 chars of prompt
                    f.write("\n\n=== END ===")
                self._debug_prompt_count += 1

            # Create batch request
            batch_requests.append(
                {
                    "custom_id": f"{self.specialist_name}-batch-{batch_num:03d}",
                    "prompt": prompt,
                }
            )

        print(
            f"   📦 Prepared {len(batch_requests)} batch requests for {total_files} files"
        )

        # ==========================================
        # STEP 2: Submit to Batch API
        # ==========================================
        try:
            batch_id = self.batch_api.submit_batch(
                requests=batch_requests,
                cached_context=cached_context,
                max_tokens=8000,
                prefill='{"findings": [',  # Critical: Enforce JSON format for consistency
            )

            # Save batch ID for debugging
            batch_info_file = os.path.join(
                self.report_dir, f"{self.specialist_name}-batch-info.json"
            )
            with open(batch_info_file, "w") as f:
                json.dump(
                    {
                        "batch_id": batch_id,
                        "total_requests": len(batch_requests),
                        "total_files": total_files,
                        "batch_size": batch_size,
                        "submitted_at": datetime.now().isoformat(),
                    },
                    f,
                    indent=2,
                )

        except Exception as e:
            print(f"   ❌ Batch submission failed: {e}")
            print(f"   🔄 Falling back to standard API...")
            return super().stage3_analyze_content(batch_size)

        # ==========================================
        # STEP 3: Wait for completion
        # ==========================================
        try:
            print(f"DEBUG_TRACE: Calling wait_for_completion")
            sys.stdout.flush()
            results = self.batch_api.wait_for_completion(
                batch_id,
                poll_interval=30,  # Check every 30 seconds
                max_wait_hours=2,  # Max 2 hours (batches typically complete in <1h)
            )

        except Exception as e:
            print(f"   ❌ Batch processing failed: {e}")
            raise SpecialistFailureException(
                specialist=self.specialist_name,
                error=f"Batch API failed: {e}",
                batch_failures=[{"batch_id": batch_id, "error": str(e)}],
            )

        # ==========================================
        # STEP 4: Process and merge results
        # ==========================================
        print(f"\n📊 Processing batch results...")
        print(
            f"DEBUG_TRACE: Finished wait_for_completion. Results type: {type(results)}, len: {len(results) if results else 'None'}"
        )
        sys.stdout.flush()

        # DEBUG: Save results array to file
        debug_results_file = os.path.join(
            self.report_dir, f"debug_results_{self.specialist_name}.txt"
        )
        try:
            with open(debug_results_file, "w") as f:
                f.write(f"Results count: {len(results)}\n\n")
                for i, r in enumerate(results):
                    f.write(f"Result {i + 1}:\n")
                    f.write(f"  custom_id: {r.get('custom_id', 'MISSING')}\n")
                    f.write(f"  has_response: {'response' in r}\n")
                    f.write(f"  has_error: {'error' in r}\n")
                    f.write(f"  response_length: {len(r.get('response', ''))}\n\n")
            print(f"   🔍 DEBUG: Saved results debug info")
        except Exception as e:
            print(f"   ⚠️ DEBUG: Error saving results: {e}")

        all_findings = []
        total_cost = 0.0

        for result in results:
            print(
                f"DEBUG_TRACE: Processing result custom_id: {result.get('custom_id')}"
            )
            sys.stdout.flush()
            custom_id = result["custom_id"]

            # Check for errors
            if "error" in result:
                print(f"   ⚠️  Batch {custom_id} failed: {result['error']}")
                continue

            # Parse findings from response
            findings = self._parse_batch_result(result["response"])

            # DEBUG: Log parsed findings count BEFORE any processing
            print(f"      🔍 DEBUG: Parsed {len(findings)} findings from response")
            if findings:
                print(
                    f"      🔍 DEBUG: First finding: {findings[0].get('id', 'unknown')}"
                )

            # Reassign IDs and sanitize
            if self.id_generator and findings:
                findings = self._reassign_issue_ids(findings)
            findings = self._sanitize_findings(findings)

            # DEBUG: Log findings count AFTER processing
            print(f"      🔍 DEBUG: After processing: {len(findings)} findings")

            all_findings.extend(findings)
            total_cost += result["cost_usd"]

            print(
                f"   ✅ {custom_id}: {len(findings)} findings (${result['cost_usd']:.4f})"
            )

        # Calculate savings vs standard API
        standard_api_cost = total_cost * 2  # Batch API is 50% off
        savings = standard_api_cost - total_cost
        savings_percent = (
            (savings / standard_api_cost * 100) if standard_api_cost > 0 else 0
        )

        print(f"\n💰 BATCH API COST SUMMARY:")
        print(f"   Batch API cost: ${total_cost:.4f}")
        print(f"   Standard API cost: ${standard_api_cost:.4f} (estimated)")
        print(f"   Savings: ${savings:.4f} ({savings_percent:.1f}% reduction)")

        self.findings = all_findings
        print(f"\n   ✅ Total findings: {len(all_findings)} across {total_files} files")

        return all_findings

    def _build_cached_context_for_batch(self) -> Optional[str]:
        """
        Build cached context for Batch API prompt caching.

        This content will be cached across all batch requests for:
        - 90% discount on cache reads ($0.15/M vs $1.50/M batch pricing)
        - Combined savings: 95% off standard pricing!

        Returns:
            Cached context string or None
        """
        # Build site information and file contract summary
        # This is the same content repeated across all batches
        cached_parts = []

        # Site information
        site_name = os.path.basename(self.wordpress_path)
        cached_parts.append(
            f"""WORDPRESS SITE INFORMATION:
- Site: {site_name}
- Path: {self.wordpress_path}
- Total files: {len(self.file_contract.get("files", []))}
- Specialist: {self.specialist_name}
"""
        )

        # File contract summary (if available)
        if self.file_contract and self.file_contract.get("total_files", 0) > 0:
            cached_parts.append(
                f"""
FILE SCAN CONTRACT:
- Total files: {self.file_contract["total_files"]}
- File types: {", ".join(self.file_contract.get("file_types", {}).keys())}
"""
            )

        # Security audit context - ENCOURAGING, not restrictive
        # The detailed instructions are in the user prompt, not here
        cached_parts.append(
            """
SECURITY AUDIT CONTEXT:
You are a security expert analyzing WordPress code for vulnerabilities.
Report all security issues you find with complete evidence and context.
"""
        )

        return "\n".join(cached_parts)

    def _parse_batch_result(self, response: str) -> List[Dict]:
        """
        Parse findings from batch API response.

        Args:
            response: Raw JSON response from Claude

        Returns:
            List of findings
        """
        try:
            print(
                f"DEBUG_TRACE: _parse_batch_result called. Response len: {len(response)}"
            )
            # traceback.print_stack() # Uncomment if needed, but might be too noisy
            sys.stdout.flush()
            # DEBUG: Save ALL responses to inspect what Claude is returning
            if not hasattr(self, "_debug_response_count"):
                self._debug_response_count = 0

            # Save all responses (no limit) for comprehensive debugging
            if True:  # Always save
                debug_file = os.path.join(
                    self.report_dir,
                    f"debug_batch_response_{self.specialist_name}_{self._debug_response_count + 1}.txt",
                )
                with open(debug_file, "w", encoding="utf-8") as f:
                    f.write(
                        f"=== RAW BATCH RESPONSE {self._debug_response_count + 1} ===\n\n"
                    )
                    f.write(f"Response length: {len(response)} chars\n\n")
                    f.write(response)  # FULL response, not truncated
                    f.write("\n\n=== END ===")
                self._debug_response_count += 1

            # Extract JSON from response (batch API uses prefill, always complete)
            findings_json = self._extract_json(response, is_batch_response=True)

            # DEBUG: Log what _extract_json returned
            print(f"DEBUG_TRACE: _extract_json returned {len(findings_json)} chars")
            sys.stdout.flush()

            # Parse JSON
            findings_data = json.loads(findings_json)

            # DEBUG: Log parsed data structure
            print(f"DEBUG_TRACE: Parsed JSON has keys: {list(findings_data.keys())}")
            sys.stdout.flush()

            # Get findings array
            findings = findings_data.get("findings", [])

            # DEBUG: Log findings count
            print(f"DEBUG_TRACE: Got {len(findings)} findings from JSON")
            sys.stdout.flush()

            if not isinstance(findings, list):
                print(f"      ⚠️  'findings' is not a list, got: {type(findings)}")
                return []

            return findings

        except json.JSONDecodeError as e:
            print(f"      ⚠️  JSON parse error in batch result: {e}")
            return []

    # ==========================================
    # OVERRIDE: Run method with batch API stats
    # ==========================================

    def run(self) -> Dict:
        """
        Execute all three stages and return findings.

        Adds batch API cost tracking to the standard report.

        Returns:
            Complete findings report in standard format
        """
        # Run standard three-stage process
        report = super().run()

        # Add batch API cost information if used
        if self.use_batch_api and self.batch_api:
            batch_cost = self.batch_api.get_total_cost()

            # Add batch costs to shared executor for centralized tracking
            if self.claude_executor and hasattr(self.claude_executor, "api_client"):
                if self.claude_executor.api_client and hasattr(
                    self.claude_executor.api_client, "add_batch_cost"
                ):
                    self.claude_executor.api_client.add_batch_cost(batch_cost)
                    print(
                        f"      💰 Added ${batch_cost:.4f} batch cost to session tracking"
                    )

            report["scan_metadata"]["batch_api"] = {
                "enabled": True,
                "total_cost_usd": round(batch_cost, 4),
                "discount_percent": 50,
                "processing_method": "async",
            }

            # Estimate standard API cost for comparison
            standard_cost = batch_cost * 2
            savings = standard_cost - batch_cost

            report["scan_metadata"]["cost_comparison"] = {
                "batch_api_cost": round(batch_cost, 4),
                "standard_api_cost": round(standard_cost, 4),
                "savings_usd": round(savings, 4),
                "savings_percent": 50.0,
            }

        return report
