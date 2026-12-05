"""The log-analysis API: the request, and the strict JSON incident report it returns.

`IncidentAnalysis` is the contract for downstream tools (webhooks, chat bots,
ticketing). Every model forbids extra fields, every list and string is
bounded, and `schemas/incident-analysis.v1.json` is generated from these models
and compared with them in the tests, so the published schema and the code can
never drift apart.
"""

from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models import Category, Environment, LogLevel, Severity, TriageSource

SCHEMA_VERSION: Literal["incident-analysis/v1"] = "incident-analysis/v1"
MAX_LOG_CHARS = 200_000
MIN_LOG_CHARS = 20

_STRICT = ConfigDict(extra="forbid")


class LogAnalysisRequest(BaseModel):
    """Raw logs from an incident, plus optional context the logs cannot tell us."""

    model_config = _STRICT

    logs: str = Field(
        ...,
        min_length=MIN_LOG_CHARS,
        max_length=MAX_LOG_CHARS,
        description="Raw, noisy log text: application logs, stack traces, gateway or kubelet lines.",
    )
    service: Optional[str] = Field(None, max_length=100, description="Affected service, e.g. 'checkout'.")
    environment: Environment = Environment.PRODUCTION
    users_affected: Optional[int] = Field(None, ge=0, le=10_000_000_000)
    recent_deploy: bool = Field(False, description="True if a deploy or config change went out shortly before.")

    @field_validator("logs")
    @classmethod
    def _logs_not_blank(cls, value: str) -> str:
        """Whitespace alone is not logs."""
        if len(value.strip()) < MIN_LOG_CHARS:
            raise ValueError("logs must contain at least {} non-blank characters".format(MIN_LOG_CHARS))
        return value

    @field_validator("service")
    @classmethod
    def _tidy_service(cls, value: Optional[str]) -> Optional[str]:
        """Trim the service name; an empty one means no service."""
        return (value or "").strip() or None


class Citation(BaseModel):
    """The exact runbook step a remediation item comes from."""

    model_config = _STRICT

    step_id: str = Field(..., pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*#[1-9]\d?$", examples=["db-connection-pool#2"])
    runbook_id: str = Field(..., max_length=80)
    runbook_title: str = Field(..., max_length=200)
    path: str = Field(..., pattern=r"^runbooks/[a-z0-9-]+\.md$")
    step: int = Field(..., ge=1, le=99)


class ChecklistItem(BaseModel):
    """One remediation step. `action` is the runbook text, copied verbatim."""

    model_config = _STRICT

    order: int = Field(..., ge=1, le=20)
    action: str = Field(..., min_length=1, max_length=600)
    commands: List[str] = Field(default_factory=list, max_length=5, description="Commands quoted in the step.")
    citation: Citation
    note: Optional[str] = Field(None, max_length=200, description="Why this step applies (AI, plain English).")
    chosen_by: Literal["ai", "rules"]


class Evidence(BaseModel):
    """A log anomaly that supports the root cause, with a redacted excerpt."""

    model_config = _STRICT

    anomaly_id: str = Field(..., pattern=r"^A\d{1,2}$")
    line: int = Field(..., ge=1)
    level: LogLevel
    excerpt: str = Field(..., max_length=320)


class RootCause(BaseModel):
    """The most likely cause, how it connects to the other anomalies, and the evidence."""

    model_config = _STRICT

    summary: str = Field(..., min_length=1, max_length=500)
    anomaly_id: Optional[str] = Field(None, pattern=r"^A\d{1,2}$")
    exception: Optional[str] = Field(None, max_length=160)
    first_seen: Optional[str] = Field(None, max_length=40)
    preceding_change: Optional[str] = Field(
        None, max_length=360, description="A deploy or config change logged just before."
    )
    symptoms: List[str] = Field(default_factory=list, max_length=10, description="Anomaly IDs that look like effects.")
    evidence: List[Evidence] = Field(default_factory=list, max_length=6)
    confidence: float = Field(..., ge=0.0, le=1.0)


class LogAnomaly(BaseModel):
    """A group of repeated log records that survived noise filtering. Text is redacted."""

    model_config = _STRICT

    id: str = Field(..., pattern=r"^A\d{1,2}$")
    level: LogLevel
    message: str = Field(..., max_length=320)
    exception: Optional[str] = Field(None, max_length=160)
    exception_text: Optional[str] = Field(None, max_length=320)
    count: int = Field(..., ge=1)
    first_line: int = Field(..., ge=1)
    last_line: int = Field(..., ge=1)
    first_seen: Optional[str] = Field(None, max_length=40)
    last_seen: Optional[str] = Field(None, max_length=40)
    stack_trace: bool
    change: bool = Field(..., description="True for a deploy, rollout or config change event.")


class NoiseReport(BaseModel):
    """How much of the input was noise."""

    model_config = _STRICT

    total_lines: int = Field(..., ge=0)
    lines_ignored: int = Field(..., ge=0, description="Lines past the read limit.")
    log_records: int = Field(..., ge=0)
    noise_records_dropped: int = Field(..., ge=0)
    duplicates_collapsed: int = Field(..., ge=0)
    anomalies_found: int = Field(..., ge=0)
    level_counts: Dict[str, int]


class RunbookMatch(BaseModel):
    """A runbook retrieved for this incident and why it matched."""

    model_config = _STRICT

    runbook_id: str = Field(..., max_length=80)
    title: str = Field(..., max_length=200)
    path: str = Field(..., pattern=r"^runbooks/[a-z0-9-]+\.md$")
    score: float = Field(..., ge=0.0)
    matched_terms: List[str] = Field(default_factory=list, max_length=12)


class IncidentAnalysis(BaseModel):
    """The strict JSON incident report: root cause, cited checklist, severity and owner."""

    model_config = ConfigDict(extra="forbid", title="IncidentAnalysis")

    schema_version: Literal["incident-analysis/v1"] = SCHEMA_VERSION
    incident_id: str = Field(..., pattern=r"^inc-[0-9a-f]{12}$", description="Stable: same logs, same ID.")
    severity: Severity
    category: Category
    owning_team: str = Field(..., min_length=1, max_length=100)
    root_cause: RootCause
    remediation_checklist: List[ChecklistItem] = Field(..., max_length=8)
    anomalies: List[LogAnomaly] = Field(..., max_length=10)
    runbooks_consulted: List[RunbookMatch] = Field(..., max_length=3)
    noise: NoiseReport
    page_oncall: bool
    notify_stakeholders: bool
    update_status_page: bool
    needs_human_review: bool
    reasons: List[str] = Field(..., min_length=1, max_length=40)
    source: TriageSource


class RunbookInfo(BaseModel):
    """A runbook in the repository, as listed by GET /runbooks."""

    model_config = _STRICT

    id: str
    title: str
    category: Category
    path: str
    steps: int = Field(..., ge=1)
