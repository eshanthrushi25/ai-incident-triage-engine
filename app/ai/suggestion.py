"""The shape of what the AI may send back, checked with pydantic.

The same shape is sent to Gemini as `responseSchema`, so the model is forced
to answer in it. Anything that does not fit is rejected and the engine falls
back to the rules.
"""

import re
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models import Category, Severity

MAX_EXTRA_ACTIONS = 3
MAX_ACTION_CHARS = 200
MAX_SUMMARY_CHARS = 300

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def clean_text(value: str, limit: int) -> str:
    """Drop control characters, collapse whitespace and cut to `limit` characters."""
    text = " ".join(_CONTROL.sub(" ", value).split())
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


class AISuggestion(BaseModel):
    """Refinements the AI suggests on top of the rules' result."""

    model_config = ConfigDict(extra="forbid")

    severity: Optional[Severity] = Field(None, description="Only if the AI disagrees with the rules.")
    category: Optional[Category] = Field(None, description="Only if the AI disagrees with the rules.")
    extra_actions: List[str] = Field(default_factory=list, description="Extra first actions, not repeats.")
    summary: str = Field(..., min_length=1, description="One sentence for the on-call engineer.")

    @field_validator("extra_actions")
    @classmethod
    def _clean_actions(cls, actions: List[str]) -> List[str]:
        """Keep at most three short, non-empty actions."""
        cleaned = [clean_text(action, MAX_ACTION_CHARS) for action in actions]
        return [action for action in cleaned if action][:MAX_EXTRA_ACTIONS]

    @field_validator("summary")
    @classmethod
    def _clean_summary(cls, summary: str) -> str:
        """One tidy line, never empty."""
        cleaned = clean_text(summary, MAX_SUMMARY_CHARS)
        if not cleaned:
            raise ValueError("summary is empty")
        return cleaned


def _enum(values: List[str]) -> Dict[str, Any]:
    """A nullable string limited to the given values."""
    return {"type": "STRING", "enum": values, "nullable": True}


# Gemini's OpenAPI-style schema for AISuggestion.
RESPONSE_SCHEMA: Dict[str, Any] = {
    "type": "OBJECT",
    "properties": {
        "severity": _enum([s.value for s in Severity]),
        "category": _enum([c.value for c in Category]),
        "extra_actions": {"type": "ARRAY", "items": {"type": "STRING"}, "maxItems": MAX_EXTRA_ACTIONS},
        "summary": {"type": "STRING"},
    },
    "required": ["extra_actions", "summary"],
    "propertyOrdering": ["severity", "category", "extra_actions", "summary"],
}
