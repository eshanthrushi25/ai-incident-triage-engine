"""Safety layer: redact sensitive data and flag prompt injection before any AI call."""

from typing import Tuple

from app.models import IncidentReport
from app.safety.injection import InjectionCheck, detect_injection
from app.safety.redact import Redaction, merge_kinds, redact


def redact_report(report: IncidentReport) -> Tuple[IncidentReport, Tuple[str, ...]]:
    """A copy of the report with every free-text field redacted, plus the kinds removed.

    `model_copy` skips validation on purpose: placeholders can make a field a
    little longer than the input limit, and the copy is only used to build the
    AI prompt.
    """
    title = redact(report.title)
    description = redact(report.description)
    service = redact(report.service) if report.service else Redaction("", ())
    safe = report.model_copy(
        update={
            "title": title.text,
            "description": description.text,
            "service": service.text or None,
        }
    )
    return safe, merge_kinds(title.kinds, description.kinds, service.kinds)


def check_report(report: IncidentReport) -> InjectionCheck:
    """Look for prompt-injection attempts in every free-text field of the report."""
    return detect_injection("\n".join(filter(None, (report.title, report.description, report.service))))


__all__ = ["InjectionCheck", "Redaction", "check_report", "detect_injection", "redact", "redact_report"]
