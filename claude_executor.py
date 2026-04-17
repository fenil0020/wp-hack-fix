#!/usr/bin/env python3
"""
Claude Executor - Unified interface for CLI and API modes
Supports switching between Max subscription (CLI) and pay-per-use (API)
"""

import json
import subprocess
import time
from pathlib import Path
from typing import Any, Dict


class ClaudeExecutor:
    """
    Unified executor for Claude prompts in both CLI and API modes.

    Modes:
    - CLI: Uses claude.exe with Max subscription credits (unlimited)
    - API: Uses Anthropic API with pay-per-use billing (tracked)

    Mode is controlled by config.json: {"claude_mode": "cli" | "api"}
    """

    def __init__(self, config_path: str = "config.json"):
        """Initialize executor with mode from config."""
        self.config_path = Path(config_path)
        self.config = self._load_config()
        self.api_client = None

        # Initialize API client if API mode is configured
        if self.config.get("claude_mode") == "api":
            try:
                from claude_api_client import ClaudeAPIClient

                self.api_client = ClaudeAPIClient(str(config_path))
                print("✅ API client initialized successfully")
            except Exception as e:
                print(f"⚠️  API client init failed: {e}")
                print(f"⚠️  Will use CLI mode as fallback if needed")

    def _load_config(self) -> Dict[str, Any]:
        """Load configuration from JSON file."""
        if not self.config_path.exists():
            return {"claude_mode": "cli"}

        with open(self.config_path, "r") as f:
            return json.load(f)

    def execute(
        self,
        prompt: str,
        specialist_name: str = "unknown",
        max_tokens: int = 8000,
        timeout_seconds: int = 900,
    ) -> Dict[str, Any]:
        """
        Execute Claude prompt using configured mode.

        Args:
            prompt: The prompt to send to Claude
            specialist_name: Name of specialist (for logging)
            max_tokens: Maximum tokens for response (API mode only)
            timeout_seconds: Timeout for execution

        Returns:
            {
                'response': str,              # Claude's response
                'mode': str,                  # 'cli' or 'api'
                'cost_usd': float,           # Cost (0.0 for CLI)
                'usage': dict,               # Token usage (empty for CLI)
                'duration_seconds': float,   # Execution time
                'error': str                 # Optional error message
            }
        """
        mode = self.config.get("claude_mode", "cli")
        start_time = time.time()

        try:
            if mode == "api":
                result = self._execute_api(prompt, specialist_name, max_tokens)
            else:
                result = self._execute_cli(prompt, specialist_name, timeout_seconds)

            result["duration_seconds"] = time.time() - start_time
            result["mode"] = mode

            return result

        except Exception as e:
            return {
                "response": None,
                "error": str(e),
                "mode": mode,
                "cost_usd": 0.0,
                "usage": {},
                "duration_seconds": time.time() - start_time,
            }

    def execute_with_cache(
        self,
        cached_context: str,
        prompt: str,
        specialist_name: str = "unknown",
        max_tokens: int = 8000,
        timeout_seconds: int = 900,
    ) -> Dict[str, Any]:
        """
        Execute Claude prompt WITH CACHING for repeated content.

        Use this when you have large content that repeats across calls:
        - File contracts (sent to all 8 specialists)
        - Malware pattern libraries
        - Security guidelines

        Prompt caching saves 90% on cached tokens ($0.30/M vs $3.00/M).

        Args:
            cached_context: Large repeated content to cache (e.g., file contract)
            prompt: Specific instruction for this call
            specialist_name: Name of specialist (for logging)
            max_tokens: Maximum tokens for response
            timeout_seconds: Timeout for CLI execution

        Returns:
            Same as execute() with additional cache statistics in usage
        """
        mode = self.config.get("claude_mode", "cli")
        start_time = time.time()

        try:
            if mode == "api":
                result = self._execute_api_cached(
                    cached_context, prompt, specialist_name, max_tokens
                )
            else:
                # CLI doesn't support caching, use regular execution
                # Just concatenate context + prompt
                combined_prompt = f"{cached_context}\n\n{prompt}"
                result = self._execute_cli(
                    combined_prompt, specialist_name, timeout_seconds
                )

            result["duration_seconds"] = time.time() - start_time
            result["mode"] = mode

            return result

        except Exception as e:
            return {
                "response": None,
                "error": str(e),
                "mode": mode,
                "cost_usd": 0.0,
                "usage": {},
                "duration_seconds": time.time() - start_time,
            }

    def _execute_api(
        self, prompt: str, specialist_name: str, max_tokens: int
    ) -> Dict[str, Any]:
        """Execute via Anthropic API (pay-per-use)."""
        if not self.api_client:
            raise RuntimeError(
                "API mode configured but API client not initialized.\n"
                "Fix: pip install anthropic"
            )

        print(f"   🌐 Mode: API (pay-per-use)")
        print(f"   📊 Model: {self.config.get('model', 'unknown')}")
        print(f"   🎯 Temperature: {self.config.get('temperature', 0.0)}")

        # Show budget status
        current = self.config.get("current_usage_usd", 0.0)
        limit = self.config.get("budget_limit_usd", 20.0)
        print(f"   💰 Budget: ${current:.2f} / ${limit:.2f} used")

        # Execute API call
        result = self.api_client.query(prompt, max_tokens)

        print(f"   💳 This call: ${result['cost_usd']:.4f}")
        print(
            f"   📝 Tokens: {result['usage']['input_tokens']:,} in, {result['usage']['output_tokens']:,} out"
        )

        return {
            "response": result["response"],
            "cost_usd": result["cost_usd"],
            "usage": result["usage"],
        }

    def _execute_api_cached(
        self, cached_context: str, prompt: str, specialist_name: str, max_tokens: int
    ) -> Dict[str, Any]:
        """Execute via Anthropic API with prompt caching."""
        if not self.api_client:
            raise RuntimeError(
                "API mode configured but API client not initialized.\n"
                "Fix: pip install anthropic"
            )

        print(f"   🌐 Mode: API (pay-per-use) WITH CACHING 💾")
        print(f"   📊 Model: {self.config.get('model', 'unknown')}")
        print(f"   🎯 Temperature: {self.config.get('temperature', 0.0)}")

        # Show budget status
        budget_status = self.api_client.get_budget_status()
        session_cost = budget_status.get("session_cost_usd", 0.0)
        limit = budget_status.get("budget_limit_usd", 20.0)
        print(f"   💰 Budget: ${session_cost:.2f} / ${limit:.2f} used this scan")

        # Execute API call with caching
        result = self.api_client.query_with_cache(cached_context, prompt, max_tokens)

        # Show cost with cache details
        usage = result["usage"]
        print(f"   💳 This call: ${result['cost_usd']:.4f}")

        if usage.get("cache_creation_input_tokens", 0) > 0:
            print(
                f"   💾 Cache WRITE: {usage['cache_creation_input_tokens']:,} tokens (first specialist)"
            )
        if usage.get("cache_read_input_tokens", 0) > 0:
            saved_tokens = usage["cache_read_input_tokens"]
            # Calculate savings: 90% of what we would have paid at full price
            pricing = 3.00  # $3/M for input tokens
            savings = (saved_tokens / 1_000_000) * pricing * 0.9
            print(
                f"   ⚡ Cache READ: {saved_tokens:,} tokens (90% DISCOUNT = ${savings:.4f} saved!)"
            )

        print(f"   📝 Output: {usage['output_tokens']:,} tokens")

        return {
            "response": result["response"],
            "cost_usd": result["cost_usd"],
            "usage": result["usage"],
        }

    def _execute_cli(
        self, prompt: str, specialist_name: str, timeout_seconds: int
    ) -> Dict[str, Any]:
        """Execute via Claude CLI (Max subscription)."""
        print(f"   🖥️  Mode: CLI (Max subscription)")
        print(f"   💳 Cost: $0.00 (included in subscription)")

        # Execute Claude CLI
        result = subprocess.run(
            [r"C:\Users\Hardy\.local\bin\claude.exe"],
            input=prompt,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            errors="ignore",
        )

        if result.returncode != 0:
            stderr = result.stderr[:500] if result.stderr else "No error output"
            raise RuntimeError(
                f"CLI execution failed (code {result.returncode}): {stderr}"
            )

        return {"response": result.stdout, "cost_usd": 0.0, "usage": {}}

    def get_mode(self) -> str:
        """Get current execution mode ('cli' or 'api')."""
        return self.config.get("claude_mode", "cli")

    def get_cost_summary(self) -> Dict[str, Any]:
        """
        Get cost summary and budget status.

        Returns:
            For API mode: detailed budget info
            For CLI mode: subscription message
        """
        mode = self.get_mode()

        if mode == "api" and self.api_client:
            current = self.api_client.config.get("current_usage_usd", 0.0)
            limit = self.api_client.config.get("budget_limit_usd", 20.0)
            hard_cap = self.api_client.config.get("budget_hard_cap_usd", 50.0)

            return {
                "mode": "api",
                "current_usage_usd": current,
                "budget_limit_usd": limit,
                "budget_hard_cap_usd": hard_cap,
                "remaining_budget_usd": limit - current,
                "percent_used": (current / limit * 100) if limit > 0 else 0,
            }

        return {"mode": "cli", "cost": "Included in Max subscription"}

    def get_session_cost(self) -> float:
        """
        Get the cost accumulated in this session.

        Returns:
            Session cost in USD (0.0 for CLI mode)
        """
        mode = self.get_mode()

        if mode == "api" and self.api_client:
            session_data = self.api_client.get_session_cost()
            return session_data.get("session_cost_usd", 0.0)

        return 0.0


def main():
    """Test the executor."""
    executor = ClaudeExecutor()

    print(f"\n{'=' * 60}")
    print(f"Claude Executor Test")
    print(f"{'=' * 60}\n")

    mode = executor.get_mode()
    print(f"Current mode: {mode.upper()}")

    cost_summary = executor.get_cost_summary()
    print(f"\nCost Summary:")
    for key, value in cost_summary.items():
        print(f"  {key}: {value}")

    print(f"\n{'=' * 60}")
    print(f"Testing simple query...")
    print(f"{'=' * 60}\n")

    result = executor.execute(
        prompt="What is 2+2? Answer with just the number.",
        specialist_name="test",
        max_tokens=10,
    )

    if result.get("error"):
        print(f"\n❌ Error: {result['error']}")
    else:
        print(f"\n✅ Success!")
        print(f"Response: {result['response'][:100]}...")
        print(f"Mode: {result['mode']}")
        print(f"Cost: ${result['cost_usd']:.4f}")
        print(f"Duration: {result['duration_seconds']:.2f}s")


if __name__ == "__main__":
    main()
