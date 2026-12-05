"""Test doubles shared by the web-layer tests. No real network, no sleeping."""

from typing import Any, Dict, List, Optional

from app.ai import AIAnalysis, AISuggestion, AIUnavailable


class FakeClock:
    """A clock the test moves by hand, so nothing has to sleep."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class CountingAI:
    """A fake AI client that answers with a fixed suggestion and counts its calls."""

    def __init__(self, summary: str = "Payment errors after the deploy.", extra_actions: List[str] = ()) -> None:
        self.suggestion = AISuggestion(summary=summary, extra_actions=list(extra_actions))
        self.calls = 0

    def suggest(self, prompt: str) -> AISuggestion:
        self.calls += 1
        return self.suggestion


class DownAI:
    """A fake AI client that always fails like a timed-out Gemini call."""

    def __init__(self) -> None:
        self.calls = 0

    def suggest(self, prompt: str) -> AISuggestion:
        self.calls += 1
        raise AIUnavailable("timed out")


class FakeAnalyzer:
    """A fake log-analysis AI: answers with a fixed `AIAnalysis` and records each prompt and schema."""

    def __init__(self, answer: Optional[Dict[str, Any]] = None, error: Optional[Exception] = None) -> None:
        self.answer = answer
        self.error = error
        self.calls = 0
        self.prompts: List[str] = []
        self.schemas: List[Dict[str, Any]] = []

    def analyze(self, prompt: str, schema: Dict[str, Any]) -> AIAnalysis:
        self.calls += 1
        self.prompts.append(prompt)
        self.schemas.append(schema)
        if self.error is not None:
            raise self.error
        return AIAnalysis.model_validate(self.answer or {"root_cause": "Something broke.", "confidence": 0.5})
