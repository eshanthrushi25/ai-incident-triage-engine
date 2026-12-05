"""AI enrichment: a small Gemini REST client, its prompt and its answer schema."""

from app.ai.gemini import AIUnavailable, GeminiClient
from app.ai.prompt import build_prompt
from app.ai.suggestion import AISuggestion

__all__ = ["AISuggestion", "AIUnavailable", "GeminiClient", "build_prompt"]
