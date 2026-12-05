"""Minimal Gemini client over REST with httpx. No SDK.

Security rules this file keeps:
  * The API key goes only in the `x-goog-api-key` header, never in the URL.
  * Every failure becomes `AIUnavailable` with a fixed, safe reason. Error text
    from the network or from Google is dropped (`from None`), so neither the
    key nor any detail can reach logs, errors or responses.
  * Answers must be JSON that fits `AISuggestion`, and are size-limited.
"""

import re
from typing import Any, Dict, Optional

import httpx
from pydantic import ValidationError

from app.ai.prompt import SYSTEM_INSTRUCTION
from app.ai.suggestion import RESPONSE_SCHEMA, AISuggestion

API_ROOT = "https://generativelanguage.googleapis.com/v1beta/models"
MAX_RESPONSE_BYTES = 64 * 1024
_MODEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

# Fixed reasons, safe to show to a user.
NOT_CONFIGURED = "no API key configured"
TIMED_OUT = "timed out"
NETWORK_ERROR = "network error"
SERVICE_ERROR = "service error"
INVALID_RESPONSE = "invalid response"


class AIUnavailable(Exception):
    """AI enrichment failed. `reason` is one of the fixed phrases above, never error details."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def build_request_body(prompt: str) -> Dict[str, Any]:
    """The generateContent body: system rules, the user prompt and strict JSON output."""
    return {
        "systemInstruction": {"parts": [{"text": SYSTEM_INSTRUCTION}]},
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.2,
            "responseMimeType": "application/json",
            "responseSchema": RESPONSE_SCHEMA,
        },
    }


def parse_response(payload: Any) -> AISuggestion:
    """Pull the JSON answer out of a generateContent response and validate it."""
    try:
        parts = payload["candidates"][0]["content"]["parts"]
        text = "".join(part.get("text", "") for part in parts if not part.get("thought"))
        return AISuggestion.model_validate_json(text)
    except (KeyError, IndexError, TypeError, AttributeError, ValidationError):
        raise AIUnavailable(INVALID_RESPONSE) from None


class GeminiClient:
    """Sends one prompt to Gemini and returns a validated `AISuggestion`.

    Holds one `httpx.Client`, so connections are reused between reports.
    Pass `transport` in tests to avoid the real network.
    """

    def __init__(
        self,
        api_key: Optional[str],
        model: str = "gemini-flash-latest",
        timeout_seconds: float = 10.0,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        if not _MODEL_NAME.match(model):
            raise ValueError("GEMINI_MODEL must be a plain model name such as 'gemini-flash-latest'.")
        self._api_key = api_key or ""
        self.model = model
        self._url = "{}/{}:generateContent".format(API_ROOT, model)
        self._http = httpx.Client(timeout=timeout_seconds, transport=transport, follow_redirects=False)

    def __repr__(self) -> str:
        """Never show the key."""
        return "GeminiClient(model={!r})".format(self.model)

    def suggest(self, prompt: str) -> AISuggestion:
        """Ask Gemini for refinements. Raises `AIUnavailable` on any failure."""
        if not self._api_key:
            raise AIUnavailable(NOT_CONFIGURED)
        try:
            response = self._http.post(
                self._url,
                json=build_request_body(prompt),
                headers={"x-goog-api-key": self._api_key},
            )
        except httpx.TimeoutException:
            raise AIUnavailable(TIMED_OUT) from None
        except httpx.HTTPError:
            raise AIUnavailable(NETWORK_ERROR) from None
        if response.status_code != 200:
            raise AIUnavailable(SERVICE_ERROR)
        if len(response.content) > MAX_RESPONSE_BYTES:
            raise AIUnavailable(INVALID_RESPONSE)
        try:
            payload = response.json()
        except ValueError:
            raise AIUnavailable(INVALID_RESPONSE) from None
        return parse_response(payload)

    def close(self) -> None:
        """Close the pooled HTTP connections."""
        self._http.close()
