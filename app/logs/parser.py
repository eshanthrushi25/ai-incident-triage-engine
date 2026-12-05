"""Turn raw, noisy logs into a short, ranked list of anomalies (noise filtering).

Pipeline, all local and deterministic (same logs in, same anomalies out):
  1. Split into records. A record starts at a line with a timestamp, a level,
     a JSON object or a Go panic. Indented lines, "at ..." frames,
     "Caused by:", "Traceback" and exception lines join the record above, so a
     stack trace stays in one piece.
  2. Read each record's timestamp, level, message and exception type.
  3. Drop noise. DEBUG and TRACE always go. INFO and unlabelled lines go
     unless they hold failure words, or record a change (deploy, rollout,
     config change, migration), which is kept to correlate with the errors.
     Health checks, probes and heartbeats go unless they are warnings or worse.
  4. Collapse repeats. Records with the same signature (the message with
     numbers, IDs, IPs, hex and timestamps replaced) become one anomaly with a
     count, its first and last line.
  5. Rank: fatal before error before warning, stack traces first, then by a
     damped count, so 500 copies of one line cannot bury a single crash.

Hostile input stays cheap: at most MAX_LINES lines of MAX_LINE_CHARS characters
are read, and every pattern is anchored or bounded.
"""

import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Dict, List, Optional, Pattern, Sequence, Tuple

from app.models import LogLevel

MAX_LINES = 20_000
MAX_LINE_CHARS = 2_000
MAX_MESSAGE_CHARS = 300
MAX_TRACE_LINES = 40
MAX_ANOMALIES = 25

_MONTH = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
_TIMESTAMP = re.compile(
    r"^\[?("
    r"\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?"  # ISO 8601, nginx
    r"|" + _MONTH + r" {1,2}\d{1,2} \d{2}:\d{2}:\d{2}"  # syslog
    r"|\d{2}/" + _MONTH + r"/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4}"  # Apache / nginx access log
    r")\]?"
)
_KLOG = re.compile(r"^([IWEF])\d{4} \d{2}:\d{2}:\d{2}(?:\.\d+)?")  # Kubernetes / glog: E1205 14:03:11.123
_ACCESS_LOG = re.compile(r"^\S+ \S+ \S+ \[([^\]]{1,40})\] \"")  # 203.0.113.9 - - [05/Dec/2026:14:03:11 +0000] "GET ...
_LEVEL_NAMES = r"TRACE|DEBUG|FINE|INFO|NOTICE|WARN|WARNING|ERROR|ERR|SEVERE|CRITICAL|CRIT|FATAL|PANIC|EMERG|ALERT"
_LEVEL_UPPER = re.compile(r"\b(" + _LEVEL_NAMES + r")\b")
_LEVEL_AT_START = re.compile(r"^\[?(?:" + _LEVEL_NAMES + r")\]?[:\s]+", re.IGNORECASE)
_LEVEL_TAGGED = re.compile(
    r"(?:\[|<|\b(?:level|severity|lvl)\"?\s{0,3}[:=]\s{0,3})\"?"
    r"(trace|debug|info|notice|warn|warning|error|err|critical|crit|fatal|panic|emerg|alert)\b",
    re.IGNORECASE,
)
_LEVELS: Dict[str, LogLevel] = {
    "TRACE": LogLevel.DEBUG,
    "DEBUG": LogLevel.DEBUG,
    "FINE": LogLevel.DEBUG,
    "INFO": LogLevel.INFO,
    "NOTICE": LogLevel.INFO,
    "I": LogLevel.INFO,
    "WARN": LogLevel.WARNING,
    "WARNING": LogLevel.WARNING,
    "W": LogLevel.WARNING,
    "ERROR": LogLevel.ERROR,
    "ERR": LogLevel.ERROR,
    "SEVERE": LogLevel.ERROR,
    "E": LogLevel.ERROR,
    "CRITICAL": LogLevel.FATAL,
    "CRIT": LogLevel.FATAL,
    "FATAL": LogLevel.FATAL,
    "PANIC": LogLevel.FATAL,
    "EMERG": LogLevel.FATAL,
    "ALERT": LogLevel.FATAL,
    "F": LogLevel.FATAL,
}
_LEVEL_PREFIX_CHARS = 100  # a level word further into the line is message text, not the level

_CONTINUATION = re.compile(
    r"^(?:Traceback \(most recent call last\):"
    r"|Caused by:"
    r"|During handling of the above exception"
    r"|The above exception was the direct cause"
    r"|goroutine \d+ \["
    r"|created by \S"  # Go
    r"|[\w./*()-]{1,200}\([^()]{0,200}\)$"  # Go function frame, e.g. main.handler(0x0)
    r"|at [\w$.<>/]+[(:]"
    r"|\.\.\. \d+ (?:more|common frames omitted)"
    r"|[A-Za-z_][\w.$]{0,150}(?:Error|Exception|Exit|Interrupt|Fault)(?::|$)"
    r")"
)
_FRAME = re.compile(
    r"^\s*(?:File \"[^\"]{1,500}\", line \d+"  # Python
    r"|at [\w$.<>/]+[(:]"  # Java, Node
    r"|at .{1,300}:\d+:\d+\)?$"  # Node
    r"|goroutine \d+ \["  # Go
    r"|[\w./-]{1,300}\.go:\d+)"  # Go
)
_EXCEPTION_LINE = re.compile(
    r"^\s*(?:Caused by: )?([A-Za-z_][\w.$]{0,150}(?:Error|Exception|Exit|Interrupt|Fault|Timeout))(?::\s*(.{0,500}))?$"
)
_EXCEPTION_IN_TEXT = re.compile(r"\b([A-Za-z_][\w.$]{0,150}(?:Error|Exception))\b")
_PANIC = re.compile(r"^panic: (.{0,500})$")

_FAILURE_WORDS = re.compile(
    r"\b(?:fail(?:ed|ure|ing|s)?|errors?|exceptions?|timed? ?out|timeouts?|refused|unreachable|unavailable"
    r"|denied|forbidden|unauthori[sz]ed|crash(?:ed|ing)?|panic|fatal|killed|oom\w*|overflow|exhausted"
    r"|reset by peer|no space left|deadlock|expired|rejected|abort(?:ed)?|traceback|unhealthy|backoff)\b"
    r"|\" 5\d\d \d|\bstatus[=:] ?5\d\d\b|\b5\d\d (?:internal|bad gateway|service unavailable|gateway timeout)",
    re.IGNORECASE,
)
_CHANGE_WORDS = re.compile(
    r"\b(?:deploy(?:ed|ing|ment)?|rolled out|rollout|rolling update|released?|new version|config(?:uration)?"
    r" (?:change[ds]?|reload(?:ed)?|update[ds]?)|migration|migrated|feature flag|scaled (?:up|down|to))\b",
    re.IGNORECASE,
)
_NOISE = re.compile(
    r"(?:GET|HEAD) /(?:health|healthz|livez|readyz|ready|ping|status|metrics)\b"
    r"|kube-probe|ELB-HealthChecker|GoogleHC|\bheartbeat\b|\bkeep-?alive\b"
    r"|metrics (?:scraped|scrape|flushed|exported|pushed)",
    re.IGNORECASE,
)

_SIGNATURE_RULES: Tuple[Tuple[Pattern[str], str], ...] = (
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<id>"),
    (re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"), "<ts>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b|\b[0-9a-fA-F]{12,}\b"), "<hex>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b"), "<ip>"),
    (re.compile(r"\d+(?:\.\d+)?"), "<n>"),
)
_LEADING_JUNK = re.compile(r"^[\s\[\]:|\-–—>]+")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

LEVEL_WEIGHT: Dict[LogLevel, float] = {
    LogLevel.FATAL: 100.0,
    LogLevel.ERROR: 60.0,
    LogLevel.WARNING: 25.0,
    LogLevel.UNKNOWN: 15.0,
    LogLevel.INFO: 10.0,
    LogLevel.DEBUG: 0.0,
}
STACK_TRACE_BONUS = 30.0
ERROR_LEVELS = frozenset({LogLevel.FATAL, LogLevel.ERROR})


@dataclass
class _Record:
    """One log record while it is being built: a first line plus any continuation lines."""

    line: int
    first: str
    extra: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class Anomaly:
    """A group of log records with the same signature, after noise is removed."""

    id: str
    level: LogLevel
    message: str
    exception: Optional[str]
    exception_text: Optional[str]
    count: int
    first_line: int
    last_line: int
    first_seen: Optional[str]
    last_seen: Optional[str]
    stack_trace: bool
    change: bool
    trace: Tuple[str, ...]
    signature: str

    @property
    def is_error(self) -> bool:
        """True for ERROR and FATAL anomalies."""
        return self.level in ERROR_LEVELS


@dataclass(frozen=True)
class LogDigest:
    """What survives noise filtering, plus counts that show how much was filtered."""

    total_lines: int
    lines_ignored: int
    records: int
    noise_dropped: int
    duplicates_collapsed: int
    level_counts: Dict[str, int]
    anomalies: Tuple[Anomaly, ...]

    @property
    def error_records(self) -> int:
        """How many records (before collapsing) were ERROR or FATAL."""
        return self.level_counts.get(LogLevel.ERROR.value, 0) + self.level_counts.get(LogLevel.FATAL.value, 0)


def clean_line(line: str) -> str:
    """Drop control characters (tabs kept) and cut very long lines."""
    line = _CONTROL.sub(" ", line.rstrip())
    return line[:MAX_LINE_CHARS]


def _shorten(text: str, limit: int = MAX_MESSAGE_CHARS) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def starts_record(line: str) -> bool:
    """True if `line` begins a new log record rather than continuing the one above."""
    if not line or line[0].isspace():
        return False
    if _CONTINUATION.match(line):
        return False
    return True


def split_records(lines: Sequence[str]) -> List[_Record]:
    """Group lines into records. Blank lines end nothing and are skipped."""
    records: List[_Record] = []
    for number, raw in enumerate(lines, start=1):
        line = clean_line(raw)
        if not line.strip():
            continue
        if records and not starts_record(line):
            if len(records[-1].extra) < MAX_TRACE_LINES:
                records[-1].extra.append(line)
            continue
        records.append(_Record(number, line))
    return records


def _json_fields(line: str) -> Optional[Dict[str, object]]:
    """The fields of a one-line JSON log, or None if the line is not a JSON object."""
    if not (line.startswith("{") and line.endswith("}")):
        return None
    try:
        data = json.loads(line)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    return {str(key).lower(): value for key, value in data.items()}


def _first_string(data: Dict[str, object], *keys: str) -> Optional[str]:
    for key in keys:
        value = data.get(key)
        if isinstance(value, (str, int, float)) and str(value).strip():
            return str(value)
    return None


def find_level(line: str) -> LogLevel:
    """The level written near the start of a plain-text log line."""
    klog = _KLOG.match(line)
    if klog:
        return _LEVELS[klog.group(1)]
    if line.startswith("panic: "):
        return LogLevel.FATAL
    prefix = line[:_LEVEL_PREFIX_CHARS]
    tagged = _LEVEL_TAGGED.search(prefix)
    upper = _LEVEL_UPPER.search(prefix)
    found = min((m for m in (tagged, upper) if m), key=lambda m: m.start(), default=None)
    if found is None:
        return LogLevel.UNKNOWN
    return _LEVELS[found.group(1).upper()]


def find_timestamp(line: str) -> Optional[str]:
    """The timestamp at the start of the line, as written, or None."""
    for pattern in (_TIMESTAMP, _ACCESS_LOG):
        match = pattern.match(line)
        if match:
            return match.group(1)
    return None


def strip_prefix(line: str) -> str:
    """The message part of a line: the leading timestamp and level removed."""
    text = line
    stamp = _TIMESTAMP.match(text) or _KLOG.match(text)
    if stamp:
        text = text[stamp.end():]
    text = _LEADING_JUNK.sub("", text)
    level = _LEVEL_AT_START.match(text)
    if level:
        text = text[level.end():]
    return _LEADING_JUNK.sub("", text) or line.strip()


def find_exception(first: str, extra: Sequence[str]) -> Tuple[Optional[str], Optional[str]]:
    """The exception type in a record and its full line. For chained traces the deepest 'Caused by' wins."""
    caused_by: Optional[Tuple[str, str]] = None
    last: Optional[Tuple[str, str]] = None
    for line in extra:
        match = _EXCEPTION_LINE.match(line)
        if match:
            found = (match.group(1), line.strip())
            last = found
            if line.lstrip().startswith("Caused by:"):
                caused_by = found
    chosen = caused_by or last
    if chosen:
        name, text = chosen
        return name, _shorten(text[len("Caused by: "):] if text.startswith("Caused by: ") else text)
    for line in (first, *extra):
        panic = _PANIC.match(line.strip())
        if panic:
            return "panic", _shorten(line.strip())
    match = _EXCEPTION_IN_TEXT.search(first)
    return (match.group(1), None) if match else (None, None)


def signature(level: LogLevel, exception: Optional[str], message: str) -> str:
    """A key that is equal for repeats of the same event: variable parts are replaced."""
    text = message.lower()
    for pattern, placeholder in _SIGNATURE_RULES:
        text = pattern.sub(placeholder, text)
    return "{}|{}|{}".format(level.value, exception or "", " ".join(text.split())[:200])


@dataclass(frozen=True)
class ParsedRecord:
    """One record after its fields are read, before noise filtering."""

    line: int
    level: LogLevel
    timestamp: Optional[str]
    message: str
    exception: Optional[str]
    exception_text: Optional[str]
    stack_trace: bool
    change: bool
    trace: Tuple[str, ...]


def parse_record(record: _Record) -> ParsedRecord:
    """Read the level, timestamp, message and exception of one record."""
    first, extra = record.first, list(record.extra)
    data = _json_fields(first)
    if data is not None:
        level_text = _first_string(data, "level", "severity", "lvl", "levelname", "log.level")
        level = _LEVELS.get((level_text or "").upper(), LogLevel.UNKNOWN)
        timestamp = _first_string(data, "timestamp", "time", "ts", "@timestamp")
        message = _first_string(data, "message", "msg", "event", "error") or first
        stack = _first_string(data, "stack_trace", "stacktrace", "stack", "exception", "exc_info")
        if stack:
            extra = (stack.splitlines() + extra)[:MAX_TRACE_LINES]
    else:
        level = find_level(first)
        timestamp = find_timestamp(first)
        message = strip_prefix(first)
    stack_trace = any(_FRAME.match(line) for line in extra)
    exception, exception_text = find_exception(first, extra)
    if level is LogLevel.UNKNOWN and stack_trace:
        level = LogLevel.ERROR
    if _PANIC.match(first):
        level = LogLevel.FATAL
    change = level in (LogLevel.INFO, LogLevel.UNKNOWN) and bool(_CHANGE_WORDS.search(message))
    return ParsedRecord(
        line=record.line,
        level=level,
        timestamp=timestamp,
        message=_shorten(message),
        exception=exception,
        exception_text=exception_text,
        stack_trace=stack_trace,
        change=change,
        trace=tuple(_shorten(line, 240) for line in extra),
    )


def is_noise(record: ParsedRecord) -> bool:
    """True if the record is background noise rather than a sign of trouble."""
    if record.level is LogLevel.DEBUG:
        return True
    if record.level in (LogLevel.WARNING, LogLevel.ERROR, LogLevel.FATAL) or record.stack_trace:
        return False
    if _NOISE.search(record.message):
        return True
    if record.change:
        return False
    return not _FAILURE_WORDS.search(record.message)


def rank_score(anomaly: Anomaly) -> float:
    """Higher is more important: level first, then stack traces, then a damped count."""
    score = LEVEL_WEIGHT[anomaly.level] + (STACK_TRACE_BONUS if anomaly.stack_trace else 0.0)
    return score + 3.0 * math.sqrt(min(anomaly.count, 100))


def _group(records: Sequence[ParsedRecord]) -> List[Anomaly]:
    groups: Dict[str, Anomaly] = {}
    for record in records:
        key = signature(record.level, record.exception, record.message)
        seen = groups.get(key)
        if seen is None:
            groups[key] = Anomaly(
                id="",
                level=record.level,
                message=record.message,
                exception=record.exception,
                exception_text=record.exception_text,
                count=1,
                first_line=record.line,
                last_line=record.line,
                first_seen=record.timestamp,
                last_seen=record.timestamp,
                stack_trace=record.stack_trace,
                change=record.change,
                trace=record.trace,
                signature=key,
            )
        else:
            groups[key] = replace(
                seen,
                count=seen.count + 1,
                last_line=record.line,
                last_seen=record.timestamp or seen.last_seen,
                stack_trace=seen.stack_trace or record.stack_trace,
                trace=seen.trace or record.trace,
            )
    return list(groups.values())


def parse_logs(text: str) -> LogDigest:
    """Filter noise out of raw logs and return the ranked anomalies that remain."""
    lines = text.splitlines()
    total = len(lines)
    records = [parse_record(record) for record in split_records(lines[:MAX_LINES])]
    kept = [record for record in records if not is_noise(record)]
    anomalies = _group(kept)
    anomalies.sort(key=lambda a: (-rank_score(a), a.first_line))
    ranked = tuple(replace(a, id="A{}".format(i)) for i, a in enumerate(anomalies[:MAX_ANOMALIES], start=1))
    levels = Counter(record.level.value for record in records)
    return LogDigest(
        total_lines=total,
        lines_ignored=max(total - MAX_LINES, 0),
        records=len(records),
        noise_dropped=len(records) - len(kept),
        duplicates_collapsed=len(kept) - len(anomalies),
        level_counts=dict(sorted(levels.items())),
        anomalies=ranked,
    )


def pick_root_cause(anomalies: Sequence[Anomaly], window: int = 5) -> Optional[Anomaly]:
    """The most likely root cause: the earliest error among the top-ranked anomalies.

    The first failure usually explains the errors that follow it, which are
    symptoms. Only the top `window` anomalies compete, so one stray early error
    cannot outrank a crash that dominates the logs. Without errors, the
    top-ranked non-change anomaly is returned; without anomalies, None.
    """
    top = [a for a in anomalies[:window] if not a.change]
    errors = [a for a in top if a.is_error]
    if errors:
        return min(errors, key=lambda a: a.first_line)
    return top[0] if top else None


def preceding_change(anomalies: Sequence[Anomaly], root: Optional[Anomaly]) -> Optional[Anomaly]:
    """The last change event (deploy, rollout, config change) logged before the root cause."""
    if root is None:
        return None
    changes = [a for a in anomalies if a.change and a.first_line < root.first_line]
    return max(changes, key=lambda a: a.first_line) if changes else None


def symptoms_of(anomalies: Sequence[Anomaly], root: Optional[Anomaly], limit: int = 4) -> List[Anomaly]:
    """Error and warning anomalies first seen after the root cause: likely its downstream effects."""
    if root is None:
        return []
    later = [a for a in anomalies if a is not root and not a.change and a.first_line > root.first_line]
    later = [a for a in later if a.level in (LogLevel.FATAL, LogLevel.ERROR, LogLevel.WARNING)]
    return later[:limit]
