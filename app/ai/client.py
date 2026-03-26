"""OpenRouter-backed client for JSON-only LLM completions."""

import os
from typing import Dict, Optional

import httpx

from app.ai.exceptions import LLMGenerationError


class LLMClient:
    """Thin wrapper around OpenRouter Chat Completions for structured JSON."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        base_url: Optional[str] = None,
    ) -> None:
        self._api_key = api_key if api_key is not None else os.getenv("OPENROUTER_API_KEY")
        self.model = model if model is not None else os.getenv(
            "OPENROUTER_MODEL", "nvidia/nemotron-3-super-120b-a12b:free"
        )
        self.base_url = (
            base_url
            if base_url is not None
            else os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1")
        )

    def generate_json(self, system_prompt: str, user_prompt: str) -> str:
        """Request a JSON object response from the configured chat model."""
        if not self._api_key:
            raise LLMGenerationError("OPENROUTER_API_KEY is not set")

        headers: Dict[str, str] = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        referer = os.getenv("OPENROUTER_HTTP_REFERER")
        title = os.getenv("OPENROUTER_X_TITLE")
        if referer:
            headers["HTTP-Referer"] = referer
        if title:
            headers["X-Title"] = title

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "response_format": {"type": "json_object"},
        }

        try:
            with httpx.Client(timeout=60.0) as client:
                response = client.post(
                    f"{self.base_url.rstrip('/')}/chat/completions",
                    headers=headers,
                    json=payload,
                )
            response.raise_for_status()
            body = response.json()
        except Exception as exc:
            raise LLMGenerationError(str(exc)) from exc

        try:
            content = body["choices"][0]["message"]["content"]
        except Exception as exc:
            raise LLMGenerationError(f"Unexpected provider response shape: {body}") from exc
        if not content:
            raise LLMGenerationError("Empty response from model")
        return content.strip()

    def startup_info(self) -> Dict[str, object]:
        """Return non-secret runtime config details for startup logging."""
        return {
            "provider": "openrouter",
            "model": self.model,
            "base_url": self.base_url,
            "api_key_configured": bool(self._api_key),
            "openrouter_headers_configured": bool(
                os.getenv("OPENROUTER_HTTP_REFERER") or os.getenv("OPENROUTER_X_TITLE")
            ),
        }
