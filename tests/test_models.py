import pytest
from pydantic import ValidationError

from app.models import (
    Category,
    Environment,
    IncidentReport,
    ReporterRole,
    Severity,
    TriageResult,
    TriageSource,
)

VALID = {"title": "Checkout is down", "description": "Customers get 500 errors when paying."}


def make_report(**overrides) -> IncidentReport:
    return IncidentReport(**{**VALID, **overrides})


def make_result(**overrides) -> dict:
    data = {
        "severity": "SEV2",
        "category": "database",
        "owning_team": "Database Reliability",
        "first_actions": ["Check database health."],
        "page_oncall": True,
        "notify_stakeholders": False,
        "update_status_page": True,
        "reasons": ["Outage words found."],
        "confidence": 0.8,
        "needs_human_review": False,
    }
    data.update(overrides)
    return data


# --- IncidentReport -----------------------------------------------------------


def test_report_defaults():
    report = make_report()
    assert report.environment is Environment.PRODUCTION
    assert report.reporter_role is ReporterRole.ENGINEER
    assert report.recent_deploy is False
    assert report.service is None
    assert report.users_affected is None


def test_report_strips_whitespace():
    report = make_report(title="  Checkout is down  ", service="  payments ")
    assert report.title == "Checkout is down"
    assert report.service == "payments"


@pytest.mark.parametrize("title", ["ab", "   ab   ", "", "x" * 201])
def test_report_rejects_bad_title_length(title):
    with pytest.raises(ValidationError):
        make_report(title=title)


@pytest.mark.parametrize("description", ["too short", "x" * 5001])
def test_report_rejects_bad_description_length(description):
    with pytest.raises(ValidationError):
        make_report(description=description)


def test_report_rejects_negative_users():
    with pytest.raises(ValidationError):
        make_report(users_affected=-1)


def test_report_accepts_zero_users():
    assert make_report(users_affected=0).users_affected == 0


def test_report_rejects_long_service():
    with pytest.raises(ValidationError):
        make_report(service="s" * 101)


def test_blank_service_becomes_none():
    assert make_report(service="   ").service is None


@pytest.mark.parametrize("field, value", [("environment", "prod"), ("reporter_role", "manager")])
def test_report_rejects_unknown_enum_values(field, value):
    with pytest.raises(ValidationError):
        make_report(**{field: value})


def test_report_rejects_unknown_fields():
    with pytest.raises(ValidationError):
        make_report(priority="high")


def test_report_accepts_all_valid_choices():
    report = make_report(environment="staging", reporter_role="monitoring_alert", recent_deploy=True)
    assert report.environment is Environment.STAGING
    assert report.reporter_role is ReporterRole.MONITORING_ALERT
    assert report.recent_deploy is True


# --- TriageResult ---------------------------------------------------------------


def test_result_valid_and_defaults_to_rules_source():
    result = TriageResult(**make_result())
    assert result.severity is Severity.SEV2
    assert result.category is Category.DATABASE
    assert result.source is TriageSource.RULES


@pytest.mark.parametrize("confidence", [-0.1, 1.5])
def test_result_rejects_confidence_out_of_range(confidence):
    with pytest.raises(ValidationError):
        TriageResult(**make_result(confidence=confidence))


@pytest.mark.parametrize("field", ["reasons", "first_actions"])
def test_result_rejects_empty_lists(field):
    with pytest.raises(ValidationError):
        TriageResult(**make_result(**{field: []}))


def test_result_rejects_unknown_severity():
    with pytest.raises(ValidationError):
        TriageResult(**make_result(severity="SEV0"))


def test_result_accepts_ai_source():
    assert TriageResult(**make_result(source="ai+rules")).source is TriageSource.AI_RULES


# --- Severity helpers -----------------------------------------------------------


def test_severity_levels_order_from_most_severe():
    assert [s.level for s in Severity] == [1, 2, 3, 4]


@pytest.mark.parametrize("level, expected", [(0, "SEV1"), (1, "SEV1"), (3, "SEV3"), (9, "SEV4")])
def test_severity_from_level_clamps(level, expected):
    assert Severity.from_level(level).value == expected
