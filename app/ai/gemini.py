"""Minimal Gemini client over REST with httpx. No SDK.

Security rules this file keeps:
  * The API key goes only in the `x-goog-api-key` header, never in the URL.
  * Every failure becomes `AIUnavailable` with a fixed, safe reason. Error text
    from the network or from Google is dropped (`from None`), so neither the
    key nor any detail can reach logs, errors or responses.
  * Answers must be JSON that fits the expected model (`AISuggestion` for a
    report, `AIAnalysis` for logs), and are size-limited.
"""

import json
import re
from http import HTTPStatus
from typing import Any, Dict, Optional, Type, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from app.ai.prompt import SYSTEM_INSTRUCTION
from app.ai.rca import RCA_SYSTEM_INSTRUCTION, AIAnalysis
from app.ai.suggestion import RESPONSE_SCHEMA, AISuggestion

Answer = TypeVar("Answer", bound=BaseModel)

API_ROOT = "https://generativelanguage.googleapis.com/v1beta/models"
MAX_RESPONSE_BYTES = 64 * 1024
_MODEL_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_API_KEY = re.compile(r"^[\x21-\x7e]{1,256}$")  # printable ASCII, no spaces

# Fixed reasons, safe to show to a user.
NOT_CONFIGURED = "no API key configured"
TIMED_OUT = "timed out"
NETWORK_ERROR = "network error"
SERVICE_ERROR = "service error"
INVALID_RESPONSE = "invalid response"


class AIUnavailable(Exception):
    """AI enrichment failed. `reason` is one of the fixed phrases above, never error details."""

    def __init__(self, reason: str) -> None:
        """Keep the fixed reason phrase so callers can show it without leaking details."""
        super().__init__(reason)
        self.reason = reason


def build_request_body(
    prompt: str,
    system_instruction: str = SYSTEM_INSTRUCTION,
    schema: Optional[Dict[str, Any]] = None,
    temperature: float = 0.2,
) -> Dict[str, Any]:
    """The generateContent body: system rules, the user prompt and strict JSON output."""
    return {
        "systemInstruction": {"parts": [{"text": system_instruction}]},
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": temperature,
            "responseMimeType": "application/json",
            "responseSchema": schema if schema is not None else RESPONSE_SCHEMA,
        },
    }


def parse_response(payload: Any, model: Type[Answer] = AISuggestion) -> Answer:  # type: ignore[assignment]
    """Pull the JSON answer out of a generateContent response and validate it against `model`."""
    try:
        parts = payload["candidates"][0]["content"]["parts"]
        text = "".join(part.get("text", "") for part in parts if not part.get("thought"))
        return model.model_validate_json(text)
    except (KeyError, IndexError, TypeError, AttributeError, ValidationError):
        raise AIUnavailable(INVALID_RESPONSE) from None


def _read_capped(response: httpx.Response) -> bytes:
    """Read the body in chunks and stop as soon as it passes MAX_RESPONSE_BYTES."""
    body = bytearray()
    for chunk in response.iter_bytes():
        body.extend(chunk)
        if len(body) > MAX_RESPONSE_BYTES:
            raise AIUnavailable(INVALID_RESPONSE)
    return bytes(body)


class GeminiClient:
    """Sends one prompt to Gemini and returns a validated `AISuggestion`.

    Holds one `httpx.Client`, so connections are reused between reports.
    Pass `transport` in tests to avoid the real network.
    """

    def __init__(
        self,
        api_key: Optional[str],
        model: str = "gemini-flash-lite-latest",
        timeout_seconds: float = 10.0,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        """Check the model name and key format, then open one reusable HTTP client.

        Raises ValueError for a malformed model name or key, without echoing the key.
        """
        if not _MODEL_NAME.match(model):
            raise ValueError("GEMINI_MODEL must be a plain model name such as 'gemini-flash-lite-latest'.")
        key = (api_key or "").strip()
        if key and not _API_KEY.match(key):
            # Checked here because httpx would raise an error that carries the key itself.
            raise ValueError("GEMINI_API_KEY contains characters an API key cannot have.")
        self._api_key = key
        self.model = model
        self._url = "{}/{}:generateContent".format(API_ROOT, model)
        self._http = httpx.Client(timeout=timeout_seconds, transport=transport, follow_redirects=False)

    def __repr__(self) -> str:
        """Never show the key."""
        return "GeminiClient(model={!r})".format(self.model)

    def suggest(self, prompt: str) -> AISuggestion:
        """Ask Gemini for refinements to a report triage. Raises `AIUnavailable` on any failure."""
        return parse_response(self._generate(build_request_body(prompt)), AISuggestion)

    def analyze(self, prompt: str, schema: Dict[str, Any]) -> AIAnalysis:
        """Ask Gemini for a root-cause analysis of log anomalies. Raises `AIUnavailable` on any failure.

        Temperature 0 keeps answers as repeatable as the model allows; the
        per-request `schema` limits citations to the retrieved runbook steps.
        """
        body = build_request_body(prompt, RCA_SYSTEM_INSTRUCTION, schema, temperature=0.0)
        return parse_response(self._generate(body), AIAnalysis)

    def _generate(self, body: Dict[str, Any]) -> Any:
        """POST one generateContent request and return the decoded JSON payload."""
        if not self._api_key:
            raise AIUnavailable(NOT_CONFIGURED)
        try:
            with self._http.stream(
                "POST",
                self._url,
                json=body,
                headers={"x-goog-api-key": self._api_key},
            ) as response:
                if response.status_code != HTTPStatus.OK:
                    raise AIUnavailable(SERVICE_ERROR)
                raw = _read_capped(response)
        except httpx.TimeoutException:
            raise AIUnavailable(TIMED_OUT) from None
        except httpx.HTTPError:
            raise AIUnavailable(NETWORK_ERROR) from None
        try:
            return json.loads(raw)
        except ValueError:
            raise AIUnavailable(INVALID_RESPONSE) from None

    def close(self) -> None:
        """Close the pooled HTTP connections."""
        self._http.close()
