"""Shared model-provider interface for every package in the portfolio.

Packages never import a vendor SDK. They accept a provider object with a single
``complete`` method, so tests can script responses and the CLI can point at any
OpenAI-compatible endpoint.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Protocol


class ProviderError(RuntimeError):
    """Raised when a provider call fails in a way the caller must record."""


class Provider(Protocol):
    """Minimal contract every package depends on."""

    name: str

    def complete(self, messages: Sequence[dict], temperature: float = 0.0) -> str:
        """Return the assistant text for a chat-style message list."""
        ...


@dataclass
class FakeProvider:
    """Scripted provider used by tests. Responses are consumed in order."""

    responses: list[str] = field(default_factory=list)
    name: str = "fake"
    calls: list[list[dict]] = field(default_factory=list)

    def complete(self, messages: Sequence[dict], temperature: float = 0.0) -> str:
        self.calls.append([dict(m) for m in messages])
        if not self.responses:
            raise ProviderError("FakeProvider exhausted: no scripted response left")
        return self.responses.pop(0)


@dataclass
class OpenAICompatProvider:
    """Chat-completions client for any OpenAI-compatible endpoint."""

    base_url: str = "http://127.0.0.1:8890/v1"
    model: str = "DeepSeek-V4.1-Flash-1017"
    api_key: str = ""
    timeout: float = 120.0
    name: str = "openai-compat"

    def complete(self, messages: Sequence[dict], temperature: float = 0.0) -> str:
        payload = {
            "model": self.model,
            "messages": [dict(m) for m in messages],
            "temperature": temperature,
        }
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(
            f"{self.base_url.rstrip('/')}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise ProviderError(f"provider call failed: {exc}") from exc
        choices = body.get("choices") or []
        if not choices:
            raise ProviderError("provider returned no choices")
        content = choices[0].get("message", {}).get("content")
        if not content:
            raise ProviderError("provider returned empty content")
        return content


def provider_from_env() -> Provider:
    """Build a live provider from environment variables, or a fake one if unset."""

    base_url = os.environ.get("SEC_PORTFOLIO_BASE_URL", "http://127.0.0.1:8890/v1")
    model = os.environ.get("SEC_PORTFOLIO_MODEL", "DeepSeek-V4.1-Flash-1017")
    api_key = os.environ.get("SEC_PORTFOLIO_API_KEY", "")
    return OpenAICompatProvider(base_url=base_url, model=model, api_key=api_key)
