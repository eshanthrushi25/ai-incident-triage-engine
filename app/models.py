"""Data models: the incident report that comes in and the triage result that goes out.

Pydantic checks every field, so bad input is rejected with a clear error
before any triage logic runs.
"""

from enum import Enum
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Environment(str, Enum):
    """Where the problem is happening."""

    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"


class ReporterRole(str, Enum):
    """Who reported the incident. It changes confidence, never severity."""

    ENGINEER = "engineer"
    SUPPORT = "support"
    CUSTOMER = "customer"
    MONITORING_ALERT = "monitoring_alert"


class Severity(str, Enum):
    """Incident severity. SEV1 is the most severe."""

    SEV1 = "SEV1"  # Critical: a core service is down or data is at risk. Act now.
    SEV2 = "SEV2"  # Major: serious impact or a security risk. Page on-call.
    SEV3 = "SEV3"  # Minor: degraded or limited impact. Fix in working hours.
    SEV4 = "SEV4"  # Low: cosmetic, or no clear impact yet.

    @property
    def level(self) -> int:
        """1 for SEV1 up to 4 for SEV4, so a smaller number means more severe."""
        return int(self.value[-1])

    @classmethod
    def from_level(cls, level: int) -> "Severity":
        """Severity for a level, clamped to the 1-4 range."""
        return cls("SEV{}".format(min(max(level, 1), 4)))


class Category(str, Enum):
    """What kind of failure this is. It decides the owning team and runbook."""

    DATABASE = "database"
    NETWORK = "network"
    AUTHENTICATION = "authentication"
    DEPLOYMENT = "deployment"
    PERFORMANCE = "performance"
    INFRASTRUCTURE = "infrastructure"
    SECURITY = "security"
    THIRD_PARTY = "third_party"
    APPLICATION = "application"


class LogLevel(str, Enum):
    """A log record's level after normalising the many spellings (WARN, warning, E, SEVERE...)."""

    FATAL = "FATAL"
    ERROR = "ERROR"
    WARNING = "WARNING"
    INFO = "INFO"
    DEBUG = "DEBUG"
    UNKNOWN = "UNKNOWN"


class TriageSource(str, Enum):
    """What produced the result: the rules alone, or AI on top of the rules (step 3)."""

    RULES = "rules"
    AI_RULES = "ai+rules"


class IncidentReport(BaseModel):
    """What an on-call engineer pastes in."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    title: str = Field(
        ...,
        min_length=3,
        max_length=200,
        description="One-line summary, e.g. 'Checkout returns 500 errors'.",
    )
    description: str = Field(
        ...,
        min_length=10,
        max_length=5000,
        description="What is happening: alert text, user complaint or log snippet.",
    )
    service: Optional[str] = Field(
        None, max_length=100, description="Affected service, e.g. 'payments'."
    )
    environment: Environment = Environment.PRODUCTION
    users_affected: Optional[int] = Field(
        None, ge=0, le=10_000_000_000, description="Rough number of affected users."
    )
    recent_deploy: bool = Field(
        False, description="True if a deploy or config change went out shortly before."
    )
    reporter_role: ReporterRole = ReporterRole.ENGINEER

    @field_validator("service")
    @classmethod
    def _blank_service_is_none(cls, value: Optional[str]) -> Optional[str]:
        """Treat an empty service field the same as no service."""
        return value or None


class TriageResult(BaseModel):
    """What the engine sends back: a decision plus the reasons behind it."""

    model_config = ConfigDict(extra="forbid")

    severity: Severity
    category: Category
    owning_team: str = Field(..., min_length=1, max_length=100)
    first_actions: List[str] = Field(
        ..., min_length=1, max_length=10, description="Do these in order."
    )
    page_oncall: bool
    notify_stakeholders: bool
    update_status_page: bool
    reasons: List[str] = Field(
        ..., min_length=1, description="Why each decision was made, in plain English."
    )
    confidence: float = Field(..., ge=0.0, le=1.0)
    needs_human_review: bool
    source: TriageSource = TriageSource.RULES
