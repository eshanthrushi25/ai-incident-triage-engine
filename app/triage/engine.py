"""Triage engine: rules first, then optional AI refinement, with a safe fallback.

For one report:
  1. The rules triage the original report locally. Nothing leaves the machine.
  2. Secrets and personal data are redacted, and prompt-injection attempts are flagged.
  3. If AI is configured, Gemini sees only the redacted report, fenced as
     untrusted data, plus the rules' verdict, and suggests refinements.
  4. The rules run again with those suggestions. The AI can raise severity but
     never lower it, and the staging cap and security floor still apply.
  5. Any AI failure (no key, timeout, HTTP error, bad JSON, wrong shape) returns
     the rules result with a plain reason and no error details.

`source` is "ai+rules" only when an AI answer was actually used.
"""

from functools import lru_cache
from typing import List, Optional, Protocol, Sequence, Tuple

from app.ai import AISuggestion, AIUnavailable, GeminiClient, build_prompt
from app.config import get_settings
from app.models import IncidentReport, TriageResult, TriageSource
from app.safety import InjectionCheck, check_report, redact_report
from app.triage.rules import triage

AI_ACTION_PREFIX = "AI: "
MAX_ACTIONS = 10  # TriageResult.first_actions allows at most 10.
SECRET_KINDS = frozenset({"private key", "token", "AWS key", "API key", "secret"})

AI_OFF = "AI enrichment is off (not configured): rules-only result."
AI_FAILED = "AI enrichment was unavailable ({}): rules-only result."
UNEXPECTED = "unexpected error"


class SuggestionClient(Protocol):
    """Anything that turns a prompt into an `AISuggestion` (Gemini, or a fake in tests)."""

    def suggest(self, prompt: str) -> AISuggestion:
        """Return refinements, or raise `AIUnavailable`."""


@lru_cache(maxsize=1)
def default_client() -> Optional[GeminiClient]:
    """The Gemini client from settings, built once. None when AI is not configured."""
    settings = get_settings()
    if not settings.ai_enabled:
        return None
    try:
        return GeminiClient(settings.gemini_api_key, settings.gemini_model, settings.llm_timeout_seconds)
    except ValueError:  # Invalid GEMINI_MODEL: run rules-only rather than fail every request.
        return None


def safety_notes(kinds: Sequence[str], injection: InjectionCheck, ai_called: bool) -> List[str]:
    """Reasons about redacted data and injection attempts. Names kinds, never values."""
    notes: List[str] = []
    if kinds:
        listed = ", ".join(kinds)
        if ai_called:
            notes.append(
                "Sensitive data removed before the AI call ({}): the AI saw labelled placeholders, "
                "never the values.".format(listed)
            )
        else:
            notes.append("The report contains sensitive data ({}): nothing was sent to an AI.".format(listed))
        if SECRET_KINDS.intersection(kinds):
            notes.append("A secret was pasted into the report: rotate it if it is real.")
    if injection.flagged:
        notes.append(
            "The report contains text that tries to instruct the AI ({}): treated as untrusted data, "
            "and a human should check this triage.".format(", ".join(injection.labels))
        )
    return notes


def _action_key(action: str) -> str:
    """Comparable form of an action: lower-case letters and digits only, no 'AI:' prefix."""
    text = action.lower()
    if text.startswith(AI_ACTION_PREFIX.lower()):
        text = text[len(AI_ACTION_PREFIX) :]
    return "".join(ch for ch in text if ch.isalnum())


def add_ai_actions(actions: Sequence[str], extra: Sequence[str]) -> Tuple[List[str], int]:
    """Append new AI actions after the rules' ones, skipping repeats and capping the list."""
    merged = list(actions)
    seen = {_action_key(action) for action in merged}
    added = 0
    for action in extra:
        key = _action_key(action)
        if len(merged) >= MAX_ACTIONS:
            break
        if not key or key in seen:
            continue
        seen.add(key)
        merged.append(AI_ACTION_PREFIX + action)
        added += 1
    return merged, added


def _with_notes(result: TriageResult, notes: Sequence[str], flag_review: bool, **updates: object) -> TriageResult:
    """A validated copy of `result` with extra reasons and field updates."""
    data = result.model_dump()
    data.update(updates)
    data["reasons"] = [*result.reasons, *notes]
    data["needs_human_review"] = result.needs_human_review or flag_review
    return TriageResult.model_validate(data)


def merge_suggestion(
    report: IncidentReport,
    suggestion: AISuggestion,
    notes: Sequence[str],
    injection_flagged: bool,
) -> TriageResult:
    """Combine the AI's suggestion with the rules.

    Severity and category go back through the rules, which enforce the floor,
    the staging cap and the security guard. If the report tried to instruct
    the AI, only the summary is kept: severity, category and extra actions are
    ignored, so injected text cannot steer what the on-call engineer does.
    """
    trusted = not injection_flagged
    refined = triage(
        report,
        ai_severity=suggestion.severity if trusted else None,
        ai_category=suggestion.category if trusted else None,
    )
    ai_notes: List[str] = []
    if not trusted and (suggestion.severity or suggestion.category or suggestion.extra_actions):
        ai_notes.append(
            "The AI's severity, category and action ideas were ignored because the report contains "
            "instruction-like text."
        )
    actions, added = add_ai_actions(refined.first_actions, suggestion.extra_actions if trusted else [])
    if added:
        ai_notes.append(
            "Added {} first action{} suggested by the AI (marked 'AI:').".format(added, "" if added == 1 else "s")
        )
    ai_notes.append("AI summary: {}".format(suggestion.summary))
    return _with_notes(
        refined,
        [*notes, *ai_notes],
        injection_flagged,
        first_actions=actions,
        source=TriageSource.AI_RULES,
    )


def triage_incident(report: IncidentReport, ai_client: Optional[SuggestionClient] = None) -> TriageResult:
    """Triage a report with the rules, refined by AI when it is configured and working.

    `ai_client` defaults to the Gemini client from settings (None without a key).
    """
    rules_result = triage(report)
    injection = check_report(report)
    redacted, kinds = redact_report(report)
    client = ai_client if ai_client is not None else default_client()

    if client is None:
        return _with_notes(rules_result, [*safety_notes(kinds, injection, False), AI_OFF], injection.flagged)

    notes = safety_notes(kinds, injection, True)
    try:
        suggestion = client.suggest(build_prompt(redacted, rules_result, injection.flagged))
    except AIUnavailable as exc:
        failure = exc.reason
    except Exception:  # noqa: BLE001 - any AI bug must still return the rules result, with no details.
        failure = UNEXPECTED
    else:
        return merge_suggestion(report, suggestion, notes, injection.flagged)
    return _with_notes(rules_result, [*notes, AI_FAILED.format(failure)], injection.flagged)
