#!/usr/bin/env python3
"""
Claude Batch Processing API Client
===================================
Implements Claude's Batch API for cost-effective async processing.

Key Benefits:
- 50% discount on ALL tokens (input + output)
- Stacks with prompt caching (combined 70-75% savings)
- Processing time: <1 hour for most batches
- Perfect for non-time-critical workloads like Stage 3 file analysis

Cost Example (234 batches @ ~$0.09-0.32 each):
- Standard API: $20-25
- Batch API: $10-12.50 (50% OFF)
- Batch + Caching: $7-9 (65-70% OFF)

Trade-offs:
✅ 50% cost reduction with zero quality loss
✅ Stacks with prompt caching
✅ Perfect for non-time-critical audits
❌ Slower (results in ~1 hour vs real-time)
❌ Best-effort caching (30-98% hit rate vs 100% guaranteed)
"""

import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
import sys

# Try to import anthropic, but make it optional
try:
    import anthropic

    ANTHROPIC_AVAILABLE = True
except ImportError:
    ANTHROPIC_AVAILABLE = False
    anthropic = None


class ClaudeBatchAPI:
    """
    Claude Batch Processing API client for cost-effective async processing.

    Usage:
        batch_api = ClaudeBatchAPI(config_path="config.json")

        # Submit batch requests
        batch_id = batch_api.submit_batch(requests=[
            {"custom_id": "req1", "prompt": "Analyze file 1..."},
            {"custom_id": "req2", "prompt": "Analyze file 2..."},
        ])

        # Poll for completion
        results = batch_api.wait_for_completion(batch_id, poll_interval=30)

        # Process results
        for result in results:
            print(f"{result['custom_id']}: {result['response']}")
    """

    # Pricing per million tokens (50% OFF standard pricing)
    BATCH_PRICING = {
        "claude-sonnet-4-5-20250929": {
            "input": 1.50,  # $1.50 per million (50% off $3.00)
            "output": 7.50,  # $7.50 per million (50% off $15.00)
        },
        "claude-sonnet-4-5-20250514": {
            "input": 1.50,
            "output": 7.50,
        },
        "claude-sonnet-4-20250514": {
            "input": 1.50,
            "output": 7.50,
        },
        "claude-sonnet-3-5-20241022": {
            "input": 1.50,
            "output": 7.50,
        },
    }

    # Batch API limits
    MAX_REQUESTS_PER_BATCH = 10000  # Anthropic limit
    MAX_BATCH_SIZE_MB = 100  # Anthropic limit
    
    # JSON prefill for response consistency - used by all batch requests
    # This MUST be prepended back to responses in _retrieve_results()
    BATCH_PREFILL = '{"findings": ['

    def __init__(self, config_path: str = "config.json"):
        self.config_path = Path(config_path)
        self.config = self._load_config()

        # Track batch costs
        self.batch_costs: Dict[str, float] = {}

        # Initialize Anthropic client
        if ANTHROPIC_AVAILABLE:
            if self.config.get("anthropic_api_key"):
                self.client = anthropic.Anthropic(
                    api_key=self.config["anthropic_api_key"]
                )
            else:
                raise RuntimeError(
                    "Batch API requires anthropic_api_key in config.json"
                )
        else:
            raise RuntimeError(
                "Batch API requires anthropic package: pip install anthropic"
            )

    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from JSON file"""
        if not self.config_path.exists():
            raise RuntimeError(f"Config file not found: {self.config_path}")

        with open(self.config_path, "r") as f:
            return json.load(f)

    def submit_batch(
        self,
        requests: List[Dict[str, str]],
        cached_context: Optional[str] = None,
        max_tokens: int = 8000,
        prefill: Optional[str] = None,
    ) -> str:
        """
        Submit batch of requests to Claude Batch API.

        Args:
            requests: List of request dicts with:
                - custom_id: Unique identifier for this request
                - prompt: Prompt text to send to Claude
            cached_context: Optional cached content (for prompt caching)
            max_tokens: Maximum tokens per response
            prefill: Optional JSON prefill for response consistency (e.g., '{"findings": [')
                     NOTE: If not provided, defaults to BATCH_PREFILL class constant

        Returns:
            Batch ID for tracking

        Example:
            requests = [
                {"custom_id": "file-001", "prompt": "Analyze: ..."},
                {"custom_id": "file-002", "prompt": "Analyze: ..."},
            ]
            batch_id = batch_api.submit_batch(requests, prefill='{"findings": [')
        """
        if not requests:
            raise ValueError("Cannot submit empty batch")

        if len(requests) > self.MAX_REQUESTS_PER_BATCH:
            raise ValueError(
                f"Batch size {len(requests)} exceeds limit {self.MAX_REQUESTS_PER_BATCH}"
            )

        print(f"\n📦 Preparing batch with {len(requests)} requests...")

        # Use provided prefill or default to class constant
        # NOTE: We do NOT store this as instance variable anymore
        # Instead, _retrieve_results() will use the class constant BATCH_PREFILL
        if prefill is None:
            prefill = self.BATCH_PREFILL
        
        # Build JSONL payload for Batch API
        # Format: one JSON object per line
        jsonl_lines = []

        for req in requests:
            custom_id = req.get("custom_id")
            prompt = req.get("prompt")

            if not custom_id or not prompt:
                raise ValueError(f"Request missing custom_id or prompt: {req.keys()}")

            # Build message params with optional prefill
            messages = [{"role": "user", "content": prompt}]

            # Add prefill for JSON consistency (same as standard API)
            if prefill:
                messages.append({"role": "assistant", "content": prefill})

            params = {
                "model": self.config["model"],
                "max_tokens": max_tokens,
                "temperature": self.config.get("temperature", 0.0),
                "messages": messages,
            }

            # Add prompt caching if cached_context provided
            if cached_context:
                params["system"] = [
                    {
                        "type": "text",
                        "text": cached_context,
                        "cache_control": {"type": "ephemeral"},
                    }
                ]

            # Create JSONL entry
            jsonl_entry = {
                "custom_id": custom_id,
                "params": params,
            }

            jsonl_lines.append(json.dumps(jsonl_entry))

        # Convert to JSONL string
        jsonl_content = "\n".join(jsonl_lines)

        # Check size limit
        size_mb = len(jsonl_content.encode("utf-8")) / (1024 * 1024)
        if size_mb > self.MAX_BATCH_SIZE_MB:
            raise ValueError(
                f"Batch size {size_mb:.2f} MB exceeds limit {self.MAX_BATCH_SIZE_MB} MB"
            )

        print(f"   📊 Batch size: {size_mb:.2f} MB")
        print(f"   🚀 Submitting to Claude Batch API...")

        try:
            # Submit batch via Anthropic SDK
            message_batch = self.client.messages.batches.create(
                requests=[
                    json.loads(line) for line in jsonl_lines
                ]  # SDK expects list of dicts
            )

            batch_id = message_batch.id
            print(f"   ✅ Batch submitted: {batch_id}")
            print(f"   ⏱️  Processing time: <1 hour (typically)")
            print(f"   💰 Cost savings: 50% off standard API pricing")

            return batch_id

        except Exception as e:
            print(f"   ❌ Batch submission failed: {e}")
            raise

    def get_batch_status(self, batch_id: str) -> Dict[str, Any]:
        """
        Get status of a batch.

        Returns:
            {
                'id': str,
                'processing_status': str,  # 'in_progress', 'ended'
                'request_counts': {
                    'processing': int,
                    'succeeded': int,
                    'errored': int,
                    'canceled': int,
                    'expired': int
                },
                'ended_at': str or None,
                'created_at': str
            }
        """
        try:
            batch = self.client.messages.batches.retrieve(batch_id)

            status = {
                "id": batch.id,
                "processing_status": batch.processing_status,
                "request_counts": {
                    "processing": batch.request_counts.processing,
                    "succeeded": batch.request_counts.succeeded,
                    "errored": batch.request_counts.errored,
                    "canceled": batch.request_counts.canceled,
                    "expired": batch.request_counts.expired,
                },
                "ended_at": batch.ended_at,
                "created_at": batch.created_at,
            }

            return status

        except Exception as e:
            print(f"   ❌ Failed to get batch status: {e}")
            raise

    def wait_for_completion(
        self,
        batch_id: str,
        poll_interval: int = 30,
        max_wait_hours: int = 2,
    ) -> List[Dict[str, Any]]:
        """
        Wait for batch to complete and retrieve results.

        Args:
            batch_id: Batch ID to wait for
            poll_interval: Seconds between status checks (default: 30s)
            max_wait_hours: Maximum hours to wait (default: 2h)

        Returns:
            List of results with:
                - custom_id: Request identifier
                - response: Claude's response text
                - cost_usd: Estimated cost for this request
                - usage: Token usage stats

        Raises:
            TimeoutError: If batch doesn't complete within max_wait_hours
            RuntimeError: If batch fails or expires
        """
        print(f"\n⏳ Waiting for batch {batch_id} to complete...")
        print(f"   Poll interval: {poll_interval}s")
        print(f"   Max wait time: {max_wait_hours}h")

        start_time = time.time()
        max_wait_seconds = max_wait_hours * 3600

        while True:
            # Check timeout
            elapsed = time.time() - start_time
            if elapsed > max_wait_seconds:
                raise TimeoutError(f"Batch did not complete within {max_wait_hours}h")

            # Get status
            status = self.get_batch_status(batch_id)
            counts = status["request_counts"]

            # Log progress
            total = sum(counts.values())
            succeeded = counts["succeeded"]
            processing = counts["processing"]
            errored = counts["errored"]

            elapsed_min = elapsed / 60
            print(
                f"   [{elapsed_min:.1f}m] Progress: {succeeded}/{total} succeeded, {processing} processing, {errored} errors"
            )

            # Check if complete
            if status["processing_status"] == "ended":
                if counts["succeeded"] > 0:
                    print(f"   ✅ Batch complete: {counts['succeeded']} succeeded")
                    return self._retrieve_results(batch_id)
                elif counts["errored"] > 0:
                    raise RuntimeError(
                        f"Batch failed: {counts['errored']} requests errored"
                    )
                elif counts["expired"] > 0:
                    raise RuntimeError(
                        f"Batch expired: {counts['expired']} requests expired"
                    )
                else:
                    raise RuntimeError(f"Batch ended with unknown status: {counts}")

            # Wait before next poll
            time.sleep(poll_interval)

    def _retrieve_results(self, batch_id: str) -> List[Dict[str, Any]]:
        """
        Retrieve results from completed batch.

        Returns:
            List of result dicts with custom_id, response, cost, usage
        """
        print(f"\n📥 Retrieving results for batch {batch_id}...")

        try:
            # List all results for this batch
            results_response = self.client.messages.batches.results(batch_id)
            print(f"DEBUG_TRACE: Got results_response from API")
            sys.stdout.flush()

            # Process results
            results = []
            total_cost = 0.0

            # Results are returned as iterator - process each result directly
            for result in results_response:
                # Extract result data using SDK attributes
                custom_id = result.custom_id
                result_type = result.result.type

                if result_type == "succeeded":
                    message = result.result.message

                    # Extract response text
                    response_text = message.content[0].text

                    # CRITICAL FIX: Always prepend the BATCH_PREFILL class constant
                    # The batch API uses prefill to enforce JSON format: '{"findings": ['
                    # Claude continues from there, so we must prepend it back to get valid JSON
                    response_text = self.BATCH_PREFILL + response_text

                    # Extract usage stats
                    usage = {
                        "input_tokens": message.usage.input_tokens,
                        "output_tokens": message.usage.output_tokens,
                        "cache_creation_input_tokens": getattr(
                            message.usage, "cache_creation_input_tokens", 0
                        ),
                        "cache_read_input_tokens": getattr(
                            message.usage, "cache_read_input_tokens", 0
                        ),
                    }

                    # Calculate cost with batch discount (50% off)
                    cost = self._calculate_batch_cost(usage)
                    total_cost += cost

                    results.append(
                        {
                            "custom_id": custom_id,
                            "response": response_text,
                            "cost_usd": cost,
                            "usage": usage,
                        }
                    )
                    print(f"DEBUG_TRACE: Appended result for {custom_id}. Current results len: {len(results)}")
                    sys.stdout.flush()

                elif result_type == "errored":
                    error = result.result.error
                    print(f"   ⚠️  Request {custom_id} failed: {error}")
                    # Include error in results for handling
                    results.append(
                        {
                            "custom_id": custom_id,
                            "error": str(error),
                            "cost_usd": 0.0,
                        }
                    )

            # Store total cost for reporting
            self.batch_costs[batch_id] = total_cost

            print(f"   ✅ Retrieved {len(results)} results")
            print(f"   💰 Total batch cost: ${total_cost:.4f} (50% discount applied)")

            return results

        except Exception as e:
            print(f"   ❌ Failed to retrieve results: {e}")
            raise

    def _calculate_batch_cost(self, usage: Dict[str, int]) -> float:
        """
        Calculate cost for batch request (50% discount + cache pricing).

        Batch pricing:
        - Regular input: $1.50/M (50% off $3.00)
        - Cache write: $1.875/M (50% off $3.75)
        - Cache read: $0.15/M (50% off $0.30)
        - Output: $7.50/M (50% off $15.00)
        """
        model = self.config["model"]
        pricing = self.BATCH_PRICING.get(
            model, self.BATCH_PRICING["claude-sonnet-4-20250514"]
        )

        # Cache write cost (25% premium on batch input pricing)
        cache_write_cost = (
            (usage.get("cache_creation_input_tokens", 0) / 1_000_000)
            * pricing["input"]
            * 1.25
        )

        # Cache read cost (90% discount on batch input pricing)
        cache_read_cost = (
            (usage.get("cache_read_input_tokens", 0) / 1_000_000)
            * pricing["input"]
            * 0.10
        )

        # Regular input cost
        regular_input_tokens = (
            usage["input_tokens"]
            - usage.get("cache_creation_input_tokens", 0)
            - usage.get("cache_read_input_tokens", 0)
        )
        regular_input_cost = (regular_input_tokens / 1_000_000) * pricing["input"]

        # Output cost
        output_cost = (usage["output_tokens"] / 1_000_000) * pricing["output"]

        return cache_write_cost + cache_read_cost + regular_input_cost + output_cost

    def get_total_cost(self) -> float:
        """Get total cost across all batches in this session"""
        return sum(self.batch_costs.values())

    def cancel_batch(self, batch_id: str):
        """
        Cancel a batch that's in progress.

        Note: Only batches in 'in_progress' status can be canceled.
        Already completed or failed batches cannot be canceled.
        """
        try:
            self.client.messages.batches.cancel(batch_id)
            print(f"   ✅ Batch {batch_id} canceled")
        except Exception as e:
            print(f"   ❌ Failed to cancel batch: {e}")
            raise
