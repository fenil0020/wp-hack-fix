"""
Grok API Client for WordPress Security Audits
Uses X.AI's Grok 4.1 Fast Reasoning model via OpenAI-compatible API
"""

import json
import time
from typing import Any, Dict, Optional

import requests


class GrokAPIClient:
    """
    Client for X.AI Grok API (OpenAI-compatible)

    Pricing:
    - Input: $0.20 / 1M tokens
    - Output: $0.50 / 1M tokens
    - Cached input: $0.05 / 1M tokens
    """

    def __init__(self, config_path: str = "config.json"):
        """Initialize Grok API client with config"""
        with open(config_path, "r") as f:
            config = json.load(f)

        self.api_key = config.get("grok_api_key", "")
        self.model = config.get("grok_model", "grok-4-1-fast-reasoning")
        self.temperature = config.get("grok_temperature", 0.0)
        self.base_url = "https://api.x.ai/v1"

        if not self.api_key:
            raise ValueError("Grok API key not found in config.json")

        self.headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

        # Token pricing (per million)
        self.input_token_cost = 0.20
        self.output_token_cost = 0.50
        self.cached_input_cost = 0.05

        print(f"✅ GrokAPIClient initialized")
        print(f"   Model: {self.model}")
        print(f"   Temperature: {self.temperature}")

    def send_request(
        self,
        system_prompt: str,
        user_prompt: str,
        response_format: Optional[Dict[str, Any]] = None,
        max_retries: int = 3,
    ) -> Dict[str, Any]:
        """
        Send request to Grok API with retry logic

        Args:
            system_prompt: System message
            user_prompt: User message
            response_format: Optional JSON schema for structured output
            max_retries: Number of retry attempts

        Returns:
            Dict with response, tokens, and cost
        """
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
        }

        # Add JSON schema if provided
        if response_format:
            payload["response_format"] = response_format

        for attempt in range(max_retries):
            try:
                print(
                    f"  📤 Sending request to Grok API (attempt {attempt + 1}/{max_retries})..."
                )

                response = requests.post(
                    f"{self.base_url}/chat/completions",
                    headers=self.headers,
                    json=payload,
                    timeout=300,  # 5 minute timeout
                )

                if response.status_code == 200:
                    result = response.json()

                    # Extract data
                    content = result["choices"][0]["message"]["content"]
                    usage = result.get("usage", {})

                    input_tokens = usage.get("prompt_tokens", 0)
                    output_tokens = usage.get("completion_tokens", 0)
                    cached_tokens = usage.get("prompt_tokens_details", {}).get(
                        "cached_tokens", 0
                    )

                    # Calculate cost with tiered pricing
                    cost_info = self._calculate_cost(
                        input_tokens, output_tokens, cached_tokens
                    )

                    print(f"  ✅ Response received")
                    tier_indicator = (
                        " (Tier 2 - 2x rate!)" if cost_info["tier"] == 2 else ""
                    )
                    print(
                        f"     Input: {input_tokens:,} tokens (${cost_info['input_cost']:.4f})"
                    )
                    print(
                        f"     Output: {output_tokens:,} tokens (${cost_info['output_cost']:.4f})"
                    )
                    if cached_tokens > 0:
                        print(
                            f"     Cached: {cached_tokens:,} tokens (${cost_info['cached_cost']:.4f})"
                        )
                    print(
                        f"     Total Cost: ${cost_info['total_cost']:.4f}{tier_indicator}"
                    )

                    return {
                        "response": content,
                        "input_tokens": input_tokens,
                        "output_tokens": output_tokens,
                        "cached_tokens": cached_tokens,
                        "cost": cost_info["total_cost"],
                        "cost_info": cost_info,
                        "model": self.model,
                    }

                elif response.status_code == 429:
                    # Rate limited
                    retry_after = int(response.headers.get("Retry-After", 60))
                    print(f"  ⚠️  Rate limited. Waiting {retry_after}s...")
                    time.sleep(retry_after)
                    continue

                else:
                    error_msg = response.text
                    print(f"  ❌ API Error ({response.status_code}): {error_msg}")

                    if attempt < max_retries - 1:
                        wait_time = 2**attempt  # Exponential backoff
                        print(f"  ⏳ Retrying in {wait_time}s...")
                        time.sleep(wait_time)
                        continue
                    else:
                        raise Exception(f"Grok API error: {error_msg}")

            except requests.exceptions.Timeout:
                print(f"  ⚠️  Request timed out")
                if attempt < max_retries - 1:
                    print(f"  ⏳ Retrying...")
                    continue
                else:
                    raise Exception("Grok API request timed out after retries")

            except Exception as e:
                print(f"  ❌ Error: {str(e)}")
                if attempt < max_retries - 1:
                    wait_time = 2**attempt
                    print(f"  ⏳ Retrying in {wait_time}s...")
                    time.sleep(wait_time)
                    continue
                else:
                    raise

        raise Exception("Max retries exceeded")

    def _calculate_cost(
        self, input_tokens: int, output_tokens: int, cached_tokens: int = 0
    ) -> Dict[str, Any]:
        """
        Calculate cost in USD with tiered pricing

        Tier 1 (<128k tokens): Input $0.20, Output $0.50 per million
        Tier 2 (≥128k tokens): Input $0.40, Output $1.00 per million (doubles!)
        """
        TIER_THRESHOLD = 128_000
        total_tokens = input_tokens + output_tokens

        # Determine tier
        if total_tokens < TIER_THRESHOLD:
            input_cost_rate = 0.20
            output_cost_rate = 0.50
            tier = 1
        else:
            input_cost_rate = 0.40
            output_cost_rate = 1.00
            tier = 2

        # Cached input is same rate for both tiers
        cached_cost_rate = 0.05

        # Calculate
        regular_input = input_tokens - cached_tokens

        input_cost = regular_input * input_cost_rate / 1_000_000
        cached_cost = cached_tokens * cached_cost_rate / 1_000_000
        output_cost = output_tokens * output_cost_rate / 1_000_000
        total_cost = input_cost + cached_cost + output_cost

        return {
            "total_cost": total_cost,
            "tier": tier,
            "input_cost": input_cost,
            "cached_cost": cached_cost,
            "output_cost": output_cost,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "cached_tokens": cached_tokens,
            "total_tokens": total_tokens,
        }

    def validate_response(self, response: str, schema: Optional[Dict] = None) -> bool:
        """
        Validate that response is valid JSON matching schema

        Args:
            response: Response text from API
            schema: Optional JSON schema to validate against

        Returns:
            True if valid, False otherwise
        """
        try:
            data = json.loads(response)

            # Basic validation - check for findings structure
            if "findings" in data:
                if not isinstance(data["findings"], list):
                    print("  ⚠️  'findings' is not a list")
                    return False

                print(f"  ✅ Valid JSON with {len(data['findings'])} findings")
                return True
            else:
                print("  ⚠️  Missing 'findings' key")
                return False

        except json.JSONDecodeError as e:
            print(f"  ❌ Invalid JSON: {str(e)}")
            return False


if __name__ == "__main__":
    # Test basic functionality
    print("Testing Grok API Client...")
    print()

    try:
        client = GrokAPIClient()

        # Simple test
        result = client.send_request(
            system_prompt="You are a helpful assistant. Respond in JSON format.",
            user_prompt='Say hello in JSON format with structure: {"message": "your message here"}',
            response_format={"type": "json_object"},
        )

        print()
        print("Test Response:")
        print(result["response"])
        print()
        print(f"✅ Grok API client is working!")
        print(f"   Cost: ${result['cost']:.4f}")

    except Exception as e:
        print(f"❌ Test failed: {str(e)}")
