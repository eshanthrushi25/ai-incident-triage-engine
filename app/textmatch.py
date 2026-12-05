"""Regex helper shared by the triage rules and the prompt-injection tripwire."""

import re
from typing import Pattern


def phrases(*patterns: str) -> Pattern[str]:
    """Compile phrase patterns into one case-insensitive, whole-word regex.

    Callers normalise whitespace before matching, so a literal space in a
    pattern matches any run of spaces or line breaks inside one line.
    """
    return re.compile(r"\b(?:" + "|".join(patterns) + r")\b", re.IGNORECASE)
