"""AI enrichment: a small Gemini REST client, its prompts and its answer schemas."""

from app.ai.gemini import AIUnavailable, GeminiClient
from app.ai.prompt import build_prompt
from app.ai.rca import AIAnalysis, AIChosenStep, analysis_schema, build_rca_prompt
from app.ai.suggestion import AISuggestion

__all__ = [
    "AIAnalysis",
    "AIChosenStep",
    "AISuggestion",
    "AIUnavailable",
    "GeminiClient",
    "analysis_schema",
    "build_prompt",
    "build_rca_prompt",
]
