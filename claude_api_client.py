#!/usr/bin/env python3
"""
Claude API Client with Cost Tracking and Budget Enforcement
Supports both Claude CLI and Anthropic API with deterministic responses
"""

import json
import os
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

# Try to import anthropic, but make it optional
try:
    import anthropic

    ANTHROPIC_AVAILABLE = True
except ImportError:
    ANTHROPIC_AVAILABLE = False
    anthropic = None


class BudgetExceededError(Exception):
    """Raised when budget limit is exceeded"""

    pass


class ClaudeAPIClient:
    """Claude API client with cost tracking and budget management"""

    # Pricing per million tokens (as of Feb 2026)
    PRICING = {
        "claude-sonnet-4-6-20250217": {
            "input": 3.00,  # $3 per million input tokens
            "output": 15.00,  # $15 per million output tokens
        },
        "claude-opus-4-6-20250205": {
            "input": 5.00,  # $5 per million input tokens
            "output": 25.00,  # $25 per million output tokens
        },
        "claude-sonnet-4-5-20250929": {
            "input": 3.00,
            "output": 15.00,
        },
        "claude-sonnet-4-5-20250514": {
            "input": 3.00,
            "output": 15.00,
        },
        "claude-sonnet-4-20250514": {"input": 3.00, "output": 15.00},
        "claude-sonnet-3-5-20241022": {"input": 3.00, "output": 15.00},
    }

    def __init__(self, config_path: str = "config.json"):
        self.config_path = Path(config_path)
        self.config = self._load_config()
        self.client = None

        # Track THIS session's cost (per-scan budget enforcement)
        self.session_cost = 0.0
        self.session_tokens_input = 0
        self.session_tokens_output = 0

        # Initialize API client if API key is provided and anthropic is available
        if ANTHROPIC_AVAILABLE:
            # Support both custom endpoints (Z.ai/GLM) and official Anthropic API
            if self.config.get("glm_base_url") and self.config.get("glm_api_key"):
                # Use custom endpoint (e.g., Z.ai)
                self.client = anthropic.Anthropic(
                    api_key=self.config["glm_api_key"],
                    base_url=self.config["glm_base_url"],
                )
            elif self.config.get("anthropic_api_key"):
                # Use official Anthropic API
                self.client = anthropic.Anthropic(
                    api_key=self.config["anthropic_api_key"]
                )
            else:
                print("⚠️  API mode configured but no API key found in config.json")

    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from JSON file"""
        if not self.config_path.exists():
            # Create default config (only per-scan budget tracking)
            default_config = {
                "api_mode": "claude_cli",
                "anthropic_api_key": "",
                "budget_limit_usd": 20.0,
                "budget_hard_cap_usd": 50.0,
                "temperature": 0.0,
                "model": "claude-sonnet-4-6-20250217",
            }
            self._save_config(default_config)
            return default_config

        with open(self.config_path, "r") as f:
            return json.load(f)

    def _save_config(self, config: Dict[str, Any] = None):
        """Save configuration to JSON file"""
        if config is None:
            config = self.config

        with open(self.config_path, "w") as f:
            json.dump(config, f, indent=2)

    def _calculate_cost(self, usage: Dict[str, int]) -> float:
        """Calculate cost based on token usage"""
        model = self.config["model"]
        pricing = self.PRICING.get(model, self.PRICING["claude-sonnet-4-6-20250217"])

        input_tokens = usage.get("input_tokens", 0)
        output_tokens = usage.get("output_tokens", 0)

        input_cost = (input_tokens / 1_000_000) * pricing["input"]
        output_cost = (output_tokens / 1_000_000) * pricing["output"]

        return input_cost + output_cost

    def _check_budget(self, estimated_cost: float = 0.0):
        """
        Check if budget allows the operation.
        Uses PER-SCAN budget enforcement (session_cost) instead of cumulative.
        budget_limit_usd applies to EACH scan, not total across all scans.
        """
        # Per-scan budget check
        limit = self.config["budget_limit_usd"]
        hard_cap = self.config["budget_hard_cap_usd"]

        # Check against THIS scan's cost (session_cost)
        projected_session_cost = self.session_cost + estimated_cost

        if projected_session_cost > hard_cap:
            raise BudgetExceededError(
                f"Operation would exceed hard cap for THIS scan: ${projected_session_cost:.4f} > ${hard_cap:.2f}"
            )

        if projected_session_cost > limit:
            raise BudgetExceededError(
                f"Operation would exceed budget limit for THIS scan: ${projected_session_cost:.4f} > ${limit:.2f}. "
                f"Each scan has a ${limit:.2f} budget limit (hard cap: ${hard_cap:.2f})"
            )

    def query(self, prompt: str, max_tokens: int = 4096) -> Dict[str, Any]:
        """
        Query Claude with prompt and return response with cost tracking

        Returns:
            {
                'response': str,
                'cost_usd': float,
                'usage': {'input_tokens': int, 'output_tokens': int}
            }
        """
        # Estimate cost (rough: 1 token ≈ 4 chars)
        estimated_tokens = len(prompt) // 4
        estimated_cost = self._calculate_cost(
            {"input_tokens": estimated_tokens, "output_tokens": max_tokens}
        )

        # Check budget before making call
        self._check_budget(estimated_cost)

        # Fail-fast architecture: Check configured mode and enforce it
        claude_mode = self.config.get("claude_mode", "cli")

        if claude_mode == "api":
            # API mode: MUST use API, do NOT fall back to CLI
            if not self.client:
                # Provide diagnostic information for debugging
                raise RuntimeError(
                    f"API mode configured but Anthropic client is unavailable!\n"
                    f"Diagnostic info:\n"
                    f"  - ANTHROPIC_AVAILABLE: {ANTHROPIC_AVAILABLE}\n"
                    f"  - self.client: {self.client}\n"
                    f"  - API key present: {bool(self.config.get('anthropic_api_key'))}\n"
                    f"  - Config path: {self.config_path}\n"
                    f"\n"
                    f"Possible causes:\n"
                    f"  1. anthropic package not installed: pip install anthropic\n"
                    f"  2. Invalid API key in config.json\n"
                    f"  3. API key missing from config.json\n"
                    f"\n"
                    f"Fix: Ensure anthropic package is installed and API key is valid in config.json"
                )
            return self._query_api(prompt, max_tokens)
        else:
            # CLI mode explicitly configured
            return self._query_cli(prompt)

    def query_with_cache(
        self, cached_context: str, prompt: str, max_tokens: int = 4096
    ) -> Dict[str, Any]:
        """
        Query Claude with prompt caching for repeated content.

        Prompt caching saves 90% on cached tokens ($0.30/M vs $3.00/M).
        Use this for content that repeats across multiple calls:
        - File contracts
        - Malware pattern libraries
        - Security guidelines

        Args:
            cached_context: Large repeated content to cache (e.g., file contract)
            prompt: Specific instruction for this call
            max_tokens: Maximum tokens in response

        Returns:
            {
                'response': str,
                'cost_usd': float,
                'usage': {
                    'input_tokens': int,
                    'output_tokens': int,
                    'cache_creation_input_tokens': int,  # First call only
                    'cache_read_input_tokens': int       # Subsequent calls (90% discount)
                }
            }
        """
        # Check budget before making call
        estimated_tokens = (len(cached_context) + len(prompt)) // 4
        estimated_cost = self._calculate_cost(
            {"input_tokens": estimated_tokens, "output_tokens": max_tokens}
        )
        self._check_budget(estimated_cost)

        # Fail-fast: Ensure API mode
        if not self.client:
            raise RuntimeError("API client not initialized - check config.json")

        try:
            message = self.client.messages.create(
                model=self.config["model"],
                max_tokens=max_tokens,
                temperature=self.config["temperature"],
                system=[
                    {
                        "type": "text",
                        "text": cached_context,
                        "cache_control": {"type": "ephemeral"},
                    }
                ],
                messages=[{"role": "user", "content": prompt}],
            )

            # Extract response
            response_text = message.content[0].text

            # Calculate cost with caching discounts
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

            # Cost calculation with cache pricing
            # Cache write: $3.75/M (25% more than regular input)
            # Cache read: $0.30/M (90% discount)
            # Regular input: $3.00/M
            pricing = self.PRICING.get(
                self.config["model"], self.PRICING["claude-sonnet-4-20250514"]
            )

            cache_write_cost = (
                (usage["cache_creation_input_tokens"] / 1_000_000)
                * pricing["input"]
                * 1.25
            )
            cache_read_cost = (usage["cache_read_input_tokens"] / 1_000_000) * 0.30
            regular_input_cost = (
                (
                    usage["input_tokens"]
                    - usage["cache_creation_input_tokens"]
                    - usage["cache_read_input_tokens"]
                )
                / 1_000_000
            ) * pricing["input"]
            output_cost = (usage["output_tokens"] / 1_000_000) * pricing["output"]

            cost = cache_write_cost + cache_read_cost + regular_input_cost + output_cost

            # Debug logging with cache details
            print(f"🔍 API Call Cost Tracking (WITH CACHING):")
            print(f"   Model: {self.config['model']}")
            print(f"   Regular input tokens: {usage['input_tokens']}")
            if usage["cache_creation_input_tokens"] > 0:
                print(
                    f"   💾 Cache WRITE tokens: {usage['cache_creation_input_tokens']} (first call, +25% cost)"
                )
            if usage["cache_read_input_tokens"] > 0:
                print(
                    f"   ⚡ Cache READ tokens: {usage['cache_read_input_tokens']} (90% DISCOUNT!)"
                )
            print(f"   Output tokens: {usage['output_tokens']}")
            print(f"   Call cost: ${cost:.4f}")
            if usage["cache_read_input_tokens"] > 0:
                saved = (
                    (usage["cache_read_input_tokens"] / 1_000_000)
                    * pricing["input"]
                    * 0.9
                )
                print(f"   💰 Cache savings: ${saved:.4f} on this call")
            print(f"   Session cost before: ${self.session_cost:.4f}")

            # Update session usage
            self.session_cost += cost
            self.session_tokens_input += usage["input_tokens"]
            self.session_tokens_output += usage["output_tokens"]

            print(f"   Session cost after: ${self.session_cost:.4f}")

            return {"response": response_text, "cost_usd": cost, "usage": usage}

        except anthropic.APIError as e:
            raise Exception(f"Anthropic API error: {str(e)}")

    def _query_api(self, prompt: str, max_tokens: int) -> Dict[str, Any]:
        """Query using Anthropic API with temperature=0 for deterministic results"""
        try:
            message = self.client.messages.create(
                model=self.config["model"],
                max_tokens=max_tokens,
                temperature=self.config["temperature"],  # 0.0 for deterministic
                messages=[{"role": "user", "content": prompt}],
            )

            # Extract response
            response_text = message.content[0].text

            # Calculate actual cost
            usage = {
                "input_tokens": message.usage.input_tokens,
                "output_tokens": message.usage.output_tokens,
            }
            cost = self._calculate_cost(usage)

            # Debug logging
            print(f"🔍 API Call Cost Tracking:")
            print(f"   Model: {self.config['model']}")
            print(f"   Input tokens: {usage['input_tokens']}")
            print(f"   Output tokens: {usage['output_tokens']}")
            print(f"   Call cost: ${cost:.4f}")
            print(f"   Session cost before: ${self.session_cost:.4f}")

            # Update session usage (per-scan tracking only)
            self.session_cost += cost
            self.session_tokens_input += usage["input_tokens"]
            self.session_tokens_output += usage["output_tokens"]

            print(f"   Session cost after: ${self.session_cost:.4f}")

            return {"response": response_text, "cost_usd": cost, "usage": usage}

        except anthropic.APIError as e:
            raise Exception(f"Anthropic API error: {str(e)}")

    def create_message_with_prefill(
        self, prompt: str, prefill: str, max_tokens: int = 8000
    ) -> Dict[str, Any]:
        """
        Create message with response prefilling for JSON consistency.

        This bypasses Claude's preamble and enforces exact output format.
        Based on Claude docs: https://docs.claude.com/en/docs/test-and-evaluate/strengthen-guardrails/increase-consistency

        Args:
            prompt: The user prompt
            prefill: Start of assistant's response (e.g., '{"findings": [')
            max_tokens: Maximum tokens for response

        Returns:
            Dict with 'response' (includes prefill), 'cost_usd', 'usage'
        """
        if not self.client:
            raise Exception("API client not initialized - check API key configuration")

        try:
            # Check budget before making call
            self._check_budget()

            # Create messages with prefilled assistant response
            messages = [
                {"role": "user", "content": prompt},
                {"role": "assistant", "content": prefill},
            ]

            message = self.client.messages.create(
                model=self.config["model"],
                max_tokens=max_tokens,
                temperature=self.config["temperature"],  # 0.0 for deterministic
                messages=messages,
            )

            # Extract response and prepend the prefill
            response_text = prefill + message.content[0].text

            # Calculate actual cost
            usage = {
                "input_tokens": message.usage.input_tokens,
                "output_tokens": message.usage.output_tokens,
            }
            cost = self._calculate_cost(usage)

            # Debug logging
            print(f"🔍 API Call Cost Tracking (Prefill):")
            print(f"   Model: {self.config['model']}")
            print(f"   Input tokens: {usage['input_tokens']}")
            print(f"   Output tokens: {usage['output_tokens']}")
            print(f"   Call cost: ${cost:.4f}")
            print(f"   Session cost before: ${self.session_cost:.4f}")

            # Update session usage (per-scan tracking only)
            self.session_cost += cost
            self.session_tokens_input += usage["input_tokens"]
            self.session_tokens_output += usage["output_tokens"]

            print(f"   Session cost after: ${self.session_cost:.4f}")

            return {"response": response_text, "cost_usd": cost, "usage": usage}

        except anthropic.APIError as e:
            raise Exception(f"Anthropic API error: {str(e)}")

    def _query_cli(self, prompt: str) -> Dict[str, Any]:
        """Query using Claude CLI (fallback, no determinism guarantee)"""
        try:
            result = subprocess.run(
                ["claude", "-p", prompt], capture_output=True, text=True, timeout=300
            )

            if result.returncode != 0:
                raise Exception(f"Claude CLI error: {result.stderr}")

            return {
                "response": result.stdout,
                "cost_usd": 0.0,  # CLI doesn't track cost
                "usage": {"input_tokens": 0, "output_tokens": 0},
            }

        except subprocess.TimeoutExpired:
            raise Exception("Claude CLI timeout")
        except FileNotFoundError:
            raise Exception(
                "Claude CLI not found. Install with: pip install claude-cli"
            )

    def get_budget_status(self) -> Dict[str, Any]:
        """Get current budget status (per-scan limits only)"""
        return {
            "budget_limit_usd": self.config["budget_limit_usd"],
            "budget_hard_cap_usd": self.config["budget_hard_cap_usd"],
            "session_cost_usd": self.session_cost,
        }

    def update_budget_limit(self, new_limit: float):
        """Update budget limit (cannot exceed hard cap)"""
        if new_limit > self.config["budget_hard_cap_usd"]:
            raise ValueError(
                f"Budget limit cannot exceed hard cap: ${self.config['budget_hard_cap_usd']:.2f}"
            )

        self.config["budget_limit_usd"] = new_limit
        self._save_config()

    def send_message(self, prompt: str, max_tokens: int = 4096) -> str:
        """
        Simplified interface: send a message and get response text.

        This is a wrapper around query() for easier use in specialists.

        Args:
            prompt: Message to send to Claude
            max_tokens: Maximum tokens in response

        Returns:
            Response text as string
        """
        result = self.query(prompt, max_tokens)
        return result["response"]

    def get_session_cost(self) -> Dict[str, Any]:
        """
        Get cost for THIS session only (per-scan tracking)

        Returns:
            Dict with session_cost_usd and token usage
        """
        return {
            "session_cost_usd": self.session_cost,
            "session_tokens_input": self.session_tokens_input,
            "session_tokens_output": self.session_tokens_output,
        }

    def reset_session_cost(self):
        """Reset session cost tracker (call at start of new audit)"""
        self.session_cost = 0.0
        self.session_tokens_input = 0
        self.session_tokens_output = 0

    def add_batch_cost(self, cost_usd: float, usage: Dict[str, int] = None):
        """
        Add external batch API costs to session tracking.

        Args:
            cost_usd: Cost in USD from batch API
            usage: Optional token usage dict with input/output tokens
        """
        self.session_cost += cost_usd

        if usage:
            self.session_tokens_input += usage.get("input_tokens", 0)
            self.session_tokens_output += usage.get("output_tokens", 0)


def main():
    """Test the API client"""
    client = ClaudeAPIClient()

    print("Budget Status:")
    status = client.get_budget_status()
    for key, value in status.items():
        print(f"  {key}: {value}")

    # Test query
    try:
        result = client.query(
            "What is 2+2? Answer with just the number.", max_tokens=10
        )
        print(f"\nResponse: {result['response']}")
        print(f"Cost: ${result['cost_usd']:.6f}")
        print(f"Tokens: {result['usage']}")
    except BudgetExceededError as e:
        print(f"\nBudget Error: {e}")


if __name__ == "__main__":
    main()
