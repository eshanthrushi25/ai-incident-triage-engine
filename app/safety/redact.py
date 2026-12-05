"""Redact secrets and personal data before any text leaves the machine.

Pure functions, no I/O. Every pattern is compiled once at import time and has
bounded repeats, so a long or hostile report cannot make matching slow.

Each match is swapped for a labelled placeholder such as `[REDACTED_EMAIL]`.
The result says which kinds were found (for a reason line), never the values.
"""

import re
from dataclasses import dataclass
from typing import Callable, List, Match, Optional, Pattern, Tuple

# --- Helpers used by the replacement callbacks ----------------------------------

# Key names whose value is a secret: password=..., api_key: ..., client_secret=...
_SECRET_KEY_NAME = re.compile(
    r"passw(?:or)?d|passphrase|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|token|credential",
    re.IGNORECASE,
)
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def _digits(text: str) -> str:
    """Only the digits of a string."""
    return "".join(ch for ch in text if ch.isdigit())


def _passes_luhn(number: str) -> bool:
    """True if the digits pass the Luhn checksum that real card numbers use."""
    total = 0
    for index, ch in enumerate(reversed(number)):
        digit = int(ch)
        if index % 2 == 1:
            digit = digit * 2 - 9 if digit > 4 else digit * 2
        total += digit
    return total % 10 == 0


def _secret_pair(match: Match[str]) -> Optional[str]:
    """Redact the value of `key=value` only when the key names a secret."""
    key, separator, value = match.group(1), match.group(2), match.group(3)
    if not _SECRET_KEY_NAME.search(key) or value.startswith("[REDACTED_"):
        return None
    return "{}{}[REDACTED_SECRET]".format(key, separator)


def _card(match: Match[str]) -> Optional[str]:
    """Redact 13-19 digit numbers that pass the Luhn check."""
    return "[REDACTED_CARD]" if _passes_luhn(_digits(match.group(0))) else None


def _phone(match: Match[str]) -> Optional[str]:
    """Redact phone-like numbers, but leave dates, epoch times and counters alone.

    10-15 digits that start with '+' or '(' or use separators count as phones.
    A bare run of digits counts only if it is exactly 10 digits starting 2-9
    (a US or Indian mobile number), so a Unix timestamp like 1764950400 stays.
    """
    text = match.group(0)
    digits = _digits(text)
    if not 10 <= len(digits) <= 15 or _DATE.search(text):
        return None
    if text[0] in "+(" or len(digits) != len(text):
        return "[REDACTED_PHONE]"
    if len(digits) == 10 and digits[0] in "23456789":
        return "[REDACTED_PHONE]"
    return None


# --- Patterns, applied in this order (most specific first) ----------------------

Replacement = Callable[[Match[str]], Optional[str]]


@dataclass(frozen=True)
class Rule:
    """One kind of sensitive data: its label, pattern and replacement."""

    kind: str
    pattern: Pattern[str]
    replace: Replacement


def _fixed(placeholder: str) -> Replacement:
    """A replacement that always returns the same placeholder."""
    return lambda _match: placeholder


RULES: Tuple[Rule, ...] = (
    Rule(
        "private key",
        re.compile(
            r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----.*?(?:-----END [A-Z ]{0,30}PRIVATE KEY-----|\Z)",
            re.DOTALL,
        ),
        _fixed("[REDACTED_PRIVATE_KEY]"),
    ),
    Rule(
        "token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{0,1000}"),
        _fixed("[REDACTED_TOKEN]"),
    ),
    Rule(
        "token",
        re.compile(r"\b(Bearer)\s+[A-Za-z0-9._~+/-]{8,1000}=*", re.IGNORECASE),
        lambda m: "{} [REDACTED_TOKEN]".format(m.group(1)),
    ),
    Rule(
        "AWS key",
        re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
        _fixed("[REDACTED_AWS_KEY]"),
    ),
    Rule(
        "API key",
        re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
        _fixed("[REDACTED_API_KEY]"),
    ),
    Rule(
        "token",
        # GitHub, Slack, Stripe and OpenAI-style secret keys.
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{30,255}|xox[abprs]-[A-Za-z0-9-]{10,255}"
            r"|[sr]k_(?:live|test)_[A-Za-z0-9]{16,255}|sk-[A-Za-z0-9_-]{20,255})"
        ),
        _fixed("[REDACTED_TOKEN]"),
    ),
    Rule(
        "secret",
        re.compile(
            r"\b([A-Za-z][A-Za-z0-9_.-]{0,40})(\s{0,3}[:=]\s{0,3})"
            r"(\"[^\"\n]{0,500}\"|'[^'\n]{0,500}'|[^\s,;&\"']{1,500})"
        ),
        _secret_pair,
    ),
    Rule(
        "email address",
        re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}\b"),
        _fixed("[REDACTED_EMAIL]"),
    ),
    Rule(
        "IP address",
        re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\.?\d)"),
        _fixed("[REDACTED_IP]"),
    ),
    Rule(
        "card number",
        re.compile(r"(?<![\w.])\d(?:[ -]?\d){12,18}(?![\w])"),
        _card,
    ),
    Rule(
        "phone number",
        # Loose on purpose: `_phone` then keeps only 10-15 digit matches.
        re.compile(r"(?<![\w+])(?:\+\d{1,3}[ .-]?)?(?:\(\d{1,4}\)[ .-]?)?\d(?:[ .-]?\d){5,16}(?!\w)"),
        _phone,
    ),
)


# --- Public API -----------------------------------------------------------------


@dataclass(frozen=True)
class Redaction:
    """Redacted text plus the kinds of data removed, in a fixed order."""

    text: str
    kinds: Tuple[str, ...]

    @property
    def found(self) -> bool:
        """True if anything was redacted."""
        return bool(self.kinds)


def _apply(rule: Rule, text: str) -> Tuple[str, bool]:
    """Run one rule over the text. Returns the new text and whether it changed anything."""
    changed = False

    def swap(match: Match[str]) -> str:
        nonlocal changed
        replacement = rule.replace(match)
        if replacement is None:
            return match.group(0)
        changed = True
        return replacement

    return rule.pattern.sub(swap, text), changed


def redact(text: str) -> Redaction:
    """Replace secrets and personal data in `text` with labelled placeholders."""
    kinds: List[str] = []
    for rule in RULES:
        text, changed = _apply(rule, text)
        if changed and rule.kind not in kinds:
            kinds.append(rule.kind)
    return Redaction(text, tuple(kinds))


def merge_kinds(*groups: Tuple[str, ...]) -> Tuple[str, ...]:
    """Combine kinds from several fields, keeping the order of RULES."""
    found = {kind for group in groups for kind in group}
    order = dict.fromkeys(rule.kind for rule in RULES)
    return tuple(kind for kind in order if kind in found)
