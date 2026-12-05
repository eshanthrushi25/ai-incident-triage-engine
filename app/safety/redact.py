"""Redact secrets and personal data before any text leaves the machine.

Pure functions, no I/O. Every pattern is compiled once at import time and has
bounded repeats, so a long or hostile report cannot make matching slow.

Each match is swapped for a labelled placeholder such as `[REDACTED_EMAIL]`.
The result says which kinds were found (for a reason line), never the values.
Placeholder-like values ('password: required', 'token: null') are kept,
because they are often the diagnosis.
"""

import ipaddress
import re
from dataclasses import dataclass
from typing import Callable, List, Match, Optional, Pattern, Tuple

from app.safety.normalise import fold

# --- Helpers used by the replacement callbacks ----------------------------------

# A key is secret when its letters (separators removed) end with one of these.
_SECRET_KEY_END = re.compile(
    r"(?:password|passwd|passphrase|pwd|secret|apikey|accesskey|secretkey|privatekey|signingkey"
    r"|encryptionkey|credentials?|token|sessionid|session|cookie|sid|dsn|connectionstring)$"
)
# Values that describe a missing or masked secret rather than being one.
_NOT_A_VALUE = re.compile(
    r"(?:null|none|nil|true|false|yes|no|required|missing|invalid|expired|empty|unset|not|n/a"
    r"|failed|denied|redacted|\*+|x+|<[^>]*>|\$\{?[\w.]+\}?|%s|\{\{[^}]*\}\})",
    re.IGNORECASE,
)
_KEY_PARTS = re.compile(r"[_.\-]+")
_PHONE_GROUPS = re.compile(r"[ .\-()+]+")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_YEAR_FIRST = re.compile(r"(?:19|20)\d\d[ .-]")
# Phone numbers have 10 to 15 digits (E.164 allows at most 15).
_PHONE_MIN_DIGITS = 10
_PHONE_MAX_DIGITS = 15
# A full IPv6 address without "::" has eight groups, so seven colons.
_IPV6_FULL_COLONS = 7


def _digits(text: str) -> str:
    """Only the digits of a string."""
    return "".join(ch for ch in text if ch.isdigit())


def _passes_luhn(number: str) -> bool:
    """True if the digits pass the Luhn checksum that real card numbers use."""
    total = 0
    for index, ch in enumerate(reversed(number)):
        digit = int(ch)
        if index % 2 == 1:
            digit = digit * 2 - 9 if digit > 4 else digit * 2  # noqa: PLR2004 - Luhn doubling step
        total += digit
    return total % 10 == 0  # noqa: PLR2004 - Luhn checksum is mod 10


def _is_secret_key(key: str) -> bool:
    """'DB_PASSWORD', 'x-api-key', 'client_secret', 'db_pass' are secret; 'tokens', 'token_count' are not."""
    parts = [part for part in _KEY_PARTS.split(key.lower()) if part]
    return bool(parts) and (parts[-1] in ("pass", "pw") or bool(_SECRET_KEY_END.search("".join(parts))))


def _is_real_value(value: str) -> bool:
    """False for empty, already redacted or placeholder values like 'null' or '<your-key>'."""
    bare = value.strip("\"'").rstrip(".!?:)")
    return bool(bare) and not bare.startswith("[REDACTED_") and not _NOT_A_VALUE.fullmatch(bare)


def _secret_pair(match: Match[str]) -> Optional[str]:
    """Redact the value of `key=value` or `"key": "value"` when the key names a secret."""
    key, separator, value = match.group(1), match.group(2), match.group(3)
    if not _is_secret_key(key) or not _is_real_value(value):
        return None
    quote = value[0] if value[0] in "\"'" else ""
    return "{}{}{q}[REDACTED_SECRET]{q}".format(key, separator, q=quote)


def _auth_header(match: Match[str]) -> Optional[str]:
    """Redact the credential in an Authorization header, keeping the scheme name."""
    prefix, scheme, value = match.group(1), match.group(2), match.group(3)
    if not _is_real_value(value):
        return None
    return "{}{}[REDACTED_TOKEN]".format(prefix, scheme + " " if scheme else "")


def _flag_value(match: Match[str]) -> Optional[str]:
    """Redact the value after a CLI flag such as --password."""
    return match.group(1) + "[REDACTED_SECRET]" if _is_real_value(match.group(2)) else None


def _ipv4(match: Match[str]) -> Optional[str]:
    """Redact IPv4 addresses, but not version strings like 'version 1.2.3.4'."""
    before = match.string[max(0, match.start() - 8) : match.start()].lower()
    return None if before.endswith("version ") else "[REDACTED_IP]"


def _ipv6(match: Match[str]) -> Optional[str]:
    """Redact real IPv6 addresses; skip times (12:30:45), MACs and 'abc::def' style names."""
    text = match.group(0)
    if not any(ch.isdigit() for ch in text) or ("::" not in text and text.count(":") != _IPV6_FULL_COLONS):
        return None
    try:
        ipaddress.IPv6Address(text)
    except ValueError:
        return None
    return "[REDACTED_IP]"


def _card(match: Match[str]) -> Optional[str]:
    """Redact 13-19 digit numbers that pass the Luhn check."""
    return "[REDACTED_CARD]" if _passes_luhn(_digits(match.group(0))) else None


def _phone(match: Match[str]) -> Optional[str]:
    """Redact phone-like numbers, but leave dates, versions, IDs and counters alone.

    10-15 digits that start with '+', '(' or '00', or use separators, count as
    phones. A bare run of digits counts only if it is exactly 10 digits starting
    2-9 (a US or Indian mobile number), so a Unix timestamp like 1764950400 stays.
    Year-first strings (2026.12.05.1234) and groups of one digit (ISBN, '1 2 3 4')
    are not phones.
    """
    text = match.group(0)
    digits = _digits(text)
    if not _PHONE_MIN_DIGITS <= len(digits) <= _PHONE_MAX_DIGITS or _DATE.search(text) or _YEAR_FIRST.match(text):
        return None
    groups = [group for group in _PHONE_GROUPS.split(text) if group]
    if any(len(group) == 1 for group in groups[1:]):
        return None
    if text.startswith(("+", "(", "00")) or len(digits) != len(text):
        return "[REDACTED_PHONE]"
    if len(digits) == _PHONE_MIN_DIGITS and digits[0] in "23456789":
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
        re.compile(
            r"\b((?:Proxy-)?Authorization[ \t]{0,3}[:=][ \t]{0,3})(?:(Basic|Bearer|Token|Digest|Negotiate)[ \t]+)?"
            r"([^\s,;]{1,1000})",
            re.IGNORECASE,
        ),
        _auth_header,
    ),
    Rule(
        "token",
        re.compile(r"\b(Bearer)\s+[A-Za-z0-9._~+/-]{8,1000}=*", re.IGNORECASE),
        lambda m: "{} [REDACTED_TOKEN]".format(m.group(1)),
    ),
    Rule(
        "AWS key",
        re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?![A-Z0-9])"),
        _fixed("[REDACTED_AWS_KEY]"),
    ),
    Rule(
        "API key",
        re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
        _fixed("[REDACTED_API_KEY]"),
    ),
    Rule(
        "token",
        # GitHub, GitLab, npm, Slack, Stripe, SendGrid, webhook secrets, OpenAI/Anthropic-style keys.
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_\w{22,255}|glpat-[\w-]{20,255}|npm_[A-Za-z0-9]{36}"
            r"|xox[abprs]-[A-Za-z0-9-]{10,255}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,255}|whsec_[A-Za-z0-9]{16,255}"
            r"|SG\.[\w-]{16,64}\.[\w-]{16,128}|sk-[A-Za-z0-9_-]{20,255})"
            r"|https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{10,255}"
        ),
        _fixed("[REDACTED_TOKEN]"),
    ),
    Rule(
        "secret",
        # user:password@ inside a URL, e.g. postgres://app:pw@db/prod
        re.compile(r"(?<=://)([^\s:/@]{1,64}):[^\s@/]{1,128}(?=@)"),
        lambda m: m.group(1) + ":[REDACTED_SECRET]",
    ),
    Rule(
        "secret",
        re.compile(r"(--?(?:password|passwd|pass|pwd|token|secret|api[_-]?key)[ =])(\S{1,500})", re.IGNORECASE),
        _flag_value,
    ),
    Rule(
        "secret",
        re.compile(
            r"\b([A-Za-z][\w.-]{0,60})([\"']?[ \t]{0,10}(?:[:=]>?|->)[ \t]{0,10})"
            r"(\"(?:[^\"\\\n]|\\.){0,500}\"|'(?:[^'\\\n]|\\.){0,500}'|[^\s,;&\"']{1,500})"
        ),
        _secret_pair,
    ),
    Rule(
        "email address",
        re.compile(r"\b[\w.%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}\b"),
        _fixed("[REDACTED_EMAIL]"),
    ),
    Rule(
        "IP address",
        re.compile(
            r"(?<![\d.vV])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\.?\d)"
        ),
        _ipv4,
    ),
    Rule(
        "IP address",
        re.compile(r"\bip-(?:\d{1,3}-){3}\d{1,3}\b"),  # AWS-style host names: ip-10-0-0-1
        _fixed("[REDACTED_IP]"),
    ),
    Rule(
        "IP address",
        re.compile(r"(?<![\w:.])[0-9A-Fa-f:]{2,39}(?![\w:])"),
        _ipv6,
    ),
    Rule(
        "card number",
        re.compile(r"(?<![\d.])\d(?:[ _-]{0,2}\d){12,18}(?!\d)"),
        _card,
    ),
    Rule(
        "phone number",
        # Loose on purpose: `_phone` decides which matches are really phones.
        re.compile(r"(?<![\dA-Za-z+.])(?:(?:\+|00)\d{1,3}[ .-]?)?(?:\(\d{1,4}\)[ .-]?)?\d(?:[ .-]?\d){5,16}(?!\w)"),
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
    """Replace secrets and personal data in `text` with labelled placeholders.

    The text is Unicode-folded first (see `normalise.fold`), so look-alike or
    invisible characters copied from chat tools do not hide a secret.
    """
    text = fold(text)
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
