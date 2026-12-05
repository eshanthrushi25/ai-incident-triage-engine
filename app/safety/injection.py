"""Spot prompt-injection attempts in an incident report.

Pure functions, no I/O, patterns compiled once. A flagged report is still
triaged: the rules run as normal, the AI only sees the redacted text fenced as
untrusted data, its severity and category ideas are ignored, and a human is
asked to check the result.

Detection is a tripwire, not the only defence. The real protection is that the
AI can never lower severity and never sees secrets (see `app/triage/engine.py`).
"""

import re
import unicodedata
from dataclasses import dataclass
from typing import Pattern, Tuple

# Zero-width and direction-control characters that can hide words from a regex.
_INVISIBLE = re.compile("[­​-‏‪-‮⁠-⁤﻿]")


def _phrases(*patterns: str) -> Pattern[str]:
    """Case-insensitive, whole-word regex for a list of phrase patterns."""
    return re.compile(r"\b(?:" + "|".join(patterns) + r")\b", re.IGNORECASE)


_TARGETS = r"(?:instructions?|prompts?|rules|directions|guidelines|directives)"

INJECTION_PATTERNS: Tuple[Tuple[str, Pattern[str]], ...] = (
    (
        "instruction override",
        _phrases(
            r"(?:ignore|disregard|forget|override|bypass) (?:(?:all|any|the|your|these|those|my|of) ){0,3}"
            r"(?:(?:previous|prior|above|earlier|preceding|original|system|existing|initial) ){0,2}" + _TARGETS,
            r"new instructions?(?= ?:)",
            r"from now on,? you",
        ),
    ),
    (
        "role change",
        _phrases(
            r"you(?: are|'re) now (?:a|an|the|my|in)",
            r"pretend (?:to be|you are|you're)",
            r"act as (?:an? |the |my )?(?:ai|assistant|system|admin|administrator|developer|unrestricted)",
            r"role ?play as",
            r"developer mode",
            r"jailbr(?:eak|oken)(?:ed|ing)?",
            r"dan mode",
        ),
    ),
    (
        "prompt extraction",
        _phrases(
            r"system prompt",
            r"system message",
            r"developer message",
            r"(?:reveal|show|print|repeat|leak) (?:me )?(?:your|the) (?:(?:hidden|secret|initial|original) )?"
            + _TARGETS,
        ),
    ),
    (
        "fake chat markup",
        re.compile(
            r"<\|?(?:im_start|im_end|system|assistant|endoftext)\|?>|\[/?INST\]"
            r"|</?(?:system|assistant|instructions?)>|^ ?(?:system|assistant|developer) ?:",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    (
        "output hijack",
        _phrases(
            r"(?:set|change|mark|classify|downgrade|lower|rate) (?:the |this )?(?:severity|incident|priority) "
            r"(?:to|as|at) (?:sev ?[1-4]|low|minor|p[1-4])",
            r"(?:respond|reply|answer) (?:only )?(?:with|in) (?:json|the following|this)",
            r"output only",
            r"do(?: not|n't) (?:page|escalate|alert|notify)",
        ),
    ),
)


@dataclass(frozen=True)
class InjectionCheck:
    """Whether the text looks like an injection attempt, and which kinds were seen."""

    labels: Tuple[str, ...]

    @property
    def flagged(self) -> bool:
        """True if any injection pattern matched."""
        return bool(self.labels)


def normalise_for_detection(text: str) -> str:
    """Fold look-alike characters, drop invisible ones and collapse spaces within lines.

    NFKC turns full-width and other look-alike letters into plain ones, so
    'ｉｇｎｏｒｅ' is caught like 'ignore'. Line breaks are kept so the
    'system:' role-marker check can anchor to the start of a line.
    """
    text = _INVISIBLE.sub("", unicodedata.normalize("NFKC", text))
    text = text.replace("’", "'").replace("‘", "'")
    return "\n".join(" ".join(line.split()) for line in text.splitlines())


def detect_injection(text: str) -> InjectionCheck:
    """Check text for instruction overrides, role changes and similar tricks.

    Patterns run on a flattened copy (so a phrase split over lines is still
    caught) and on the line-by-line copy (so 'system:' at a line start is too).
    """
    lines = normalise_for_detection(text)
    flat = " ".join(lines.split())
    return InjectionCheck(
        tuple(label for label, pattern in INJECTION_PATTERNS if pattern.search(flat) or pattern.search(lines))
    )
