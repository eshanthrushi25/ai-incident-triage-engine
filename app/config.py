"""Runtime settings, read once from environment variables.

Secrets (the Gemini API key) only ever come from the environment, never from
code or the repository. See `.env.example` for the full list.
"""

import os
from dataclasses import dataclass
from functools import lru_cache
from typing import Optional


def _int_env(name: str, default: int) -> int:
    """Read a positive integer env var, falling back to `default` if unset or invalid."""
    raw = os.getenv(name, "").strip()
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


@dataclass(frozen=True)
class Settings:
    """Immutable application settings."""

    gemini_api_key: Optional[str]
    gemini_model: str
    llm_timeout_seconds: int
    rate_limit_per_minute: int

    @property
    def ai_enabled(self) -> bool:
        """AI enrichment runs only when an API key is configured."""
        return bool(self.gemini_api_key)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Build settings once per process."""
    return Settings(
        gemini_api_key=os.getenv("GEMINI_API_KEY") or None,
        gemini_model=os.getenv("GEMINI_MODEL", "gemini-flash-lite-latest"),
        llm_timeout_seconds=_int_env("LLM_TIMEOUT_SECONDS", 10),
        rate_limit_per_minute=_int_env("RATE_LIMIT_PER_MINUTE", 30),
    )
