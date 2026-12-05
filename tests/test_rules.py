import pytest

from app.models import Category, IncidentReport, Severity, TriageSource
from app.triage import catalog, triage
from app.triage.rules import detect_category, find_signals


def report(title: str, description: str, **fields) -> IncidentReport:
    return IncidentReport(title=title, description=description, **fields)


CHECKOUT_DOWN = dict(
    title="Checkout is down",
    description="Customers get 500 errors when they try to pay. Started 5 minutes ago.",
    service="checkout",
    users_affected=2500,
)
REPORTS_DOWN = dict(
    title="Reporting dashboard is down",
    description="The internal reporting dashboard returns 503 errors since 10:00.",
    service="reports",
    users_affected=50,
)
SEARCH_SLOW = dict(
    title="Search is slow",
    description="Search results take 8 seconds to load for some users.",
    service="search",
)
FOOTER_TYPO = dict(
    title="Typo on the About page",
    description="The footer says 'Copyrite' instead of 'Copyright'.",
)
SUSPICIOUS_LOGINS = dict(
    title="Suspicious login attempts on admin accounts",
    description="Thousands of failed login attempts from unknown IPs in the last hour.",
)
STAGING_KEY_LEAK = dict(
    title="AWS access key leaked in staging logs",
    description="A full access key was printed to the staging build logs, which the whole team can read.",
    environment="staging",
)

ALL_SAMPLES = [CHECKOUT_DOWN, REPORTS_DOWN, SEARCH_SLOW, FOOTER_TYPO, SUSPICIOUS_LOGINS, STAGING_KEY_LEAK]


# --- One case per severity level -------------------------------------------------


def test_sev1_outage_on_tier1_service():
    result = triage(report(**CHECKOUT_DOWN))
    assert result.severity is Severity.SEV1
    assert result.page_oncall and result.notify_stakeholders and result.update_status_page
    assert result.first_actions[0] == catalog.DECLARE_INCIDENT
    assert result.needs_human_review is False
    assert result.source is TriageSource.RULES


def test_sev2_outage_on_standard_service():
    result = triage(report(**REPORTS_DOWN))
    assert result.severity is Severity.SEV2
    assert result.page_oncall is True
    assert result.notify_stakeholders is False
    assert any("not in the service catalog" in r for r in result.reasons)


def test_sev3_slowdown_on_tier2_service():
    result = triage(report(**SEARCH_SLOW))
    assert result.severity is Severity.SEV3
    assert result.category is Category.PERFORMANCE
    assert not (result.page_oncall or result.notify_stakeholders or result.update_status_page)
    assert catalog.DECLARE_INCIDENT not in result.first_actions


def test_sev4_when_no_impact_signals():
    result = triage(report(**FOOTER_TYPO))
    assert result.severity is Severity.SEV4
    assert result.page_oncall is False


# --- Environment cap and security floor -------------------------------------------


@pytest.mark.parametrize("environment", ["staging", "development"])
def test_non_production_is_capped_at_sev3(environment):
    result = triage(report(**{**CHECKOUT_DOWN, "environment": environment}))
    assert result.severity is Severity.SEV3
    assert result.page_oncall is False
    assert result.update_status_page is False
    assert any("capped at SEV3" in r for r in result.reasons)


def test_security_keywords_force_at_least_sev2():
    result = triage(report(**SUSPICIOUS_LOGINS))
    assert result.category is Category.SECURITY
    assert result.severity.level <= Severity.SEV2.level
    assert result.page_oncall is True
    assert result.owning_team == catalog.TEAM_BY_CATEGORY[Category.SECURITY]


def test_security_in_staging_is_not_capped():
    result = triage(report(**STAGING_KEY_LEAK))
    assert result.category is Category.SECURITY
    assert result.severity is Severity.SEV2


def test_security_never_auto_updates_status_page_and_needs_review():
    result = triage(report(**SUSPICIOUS_LOGINS))
    assert result.update_status_page is False
    assert result.needs_human_review is True
    assert catalog.DECLARE_INCIDENT not in result.first_actions
    assert result.first_actions[0].startswith("Keep details out of public channels")


# --- Other severity rules ---------------------------------------------------------


@pytest.mark.parametrize(
    "users, expected",
    [(None, Severity.SEV4), (99, Severity.SEV4), (150, Severity.SEV3), (1500, Severity.SEV2), (15000, Severity.SEV1)],
)
def test_users_affected_thresholds(users, expected):
    result = triage(
        report(
            "Profile photos not updating",
            "New profile photos do not show after upload.",
            users_affected=users,
        )
    )
    assert result.severity is expected


def test_widespread_outage_is_sev1():
    result = triage(report("Website down", "The site is down for everyone, nobody can open the home page."))
    assert result.severity is Severity.SEV1


def test_data_loss_in_production_is_sev1():
    result = triage(
        report("Orders data corruption", "Some rows in the orders database are corrupted after the nightly job.")
    )
    assert result.severity is Severity.SEV1
    assert any("data loss" in r for r in result.reasons)


def test_benign_uses_of_down_are_not_outages():
    signals = find_signals("Conversion is down 20% since Monday. We scaled down the workers and it slowed down.")
    assert signals.outage == ()


@pytest.mark.parametrize(
    "text",
    ["Payments API down", "Users cannot log in", "Gateway returns 502 errors", "Service unavailable since 9am"],
)
def test_outage_phrases_are_detected(text):
    assert find_signals(text).outage


# --- Recent deploy --------------------------------------------------------------


def test_recent_deploy_adds_rollback_action():
    result = triage(report(**{**SEARCH_SLOW, "recent_deploy": True}))
    assert catalog.CONSIDER_ROLLBACK in result.first_actions
    assert any("deploy went out recently" in r for r in result.reasons)


def test_rollback_comes_right_after_declaring_the_incident():
    result = triage(report(**{**CHECKOUT_DOWN, "recent_deploy": True}))
    assert result.first_actions[:2] == [catalog.DECLARE_INCIDENT, catalog.CONSIDER_ROLLBACK]


def test_no_rollback_action_without_recent_deploy():
    assert catalog.CONSIDER_ROLLBACK not in triage(report(**SEARCH_SLOW)).first_actions


def test_recent_deploy_without_keywords_means_deployment():
    result = triage(report(**{**FOOTER_TYPO, "recent_deploy": True}))
    assert result.category is Category.DEPLOYMENT


# --- Category detection -----------------------------------------------------------


@pytest.mark.parametrize(
    "title, description, expected",
    [
        ("Postgres replication lag growing", "Replica is 20 minutes behind the primary database.", Category.DATABASE),
        (
            "DNS lookups failing for api.example.com",
            "Clients get NXDOMAIN when resolving our API host.",
            Category.NETWORK,
        ),
        (
            "SSO login loop",
            "Users are sent back to the sign in page after entering their password.",
            Category.AUTHENTICATION,
        ),
        ("Release 4.2 rollout stuck", "The deploy pipeline has been stuck at 50% for an hour.", Category.DEPLOYMENT),
        ("API latency high", "p99 response time went from 200ms to 3 seconds.", Category.PERFORMANCE),
        (
            "Kubernetes pods in CrashLoopBackOff",
            "Several nodes report disk full and pods keep restarting.",
            Category.INFRASTRUCTURE,
        ),
        (
            "Stripe webhooks failing",
            "Payment confirmations from Stripe are not arriving; their API returns errors.",
            Category.THIRD_PARTY,
        ),
        (
            "NullPointerException in order service",
            "The order page throws a NullPointerException with a stack trace.",
            Category.APPLICATION,
        ),
        (
            "Possible data breach",
            "Customer records may have been exfiltrated through unauthorized access.",
            Category.SECURITY,
        ),
    ],
)
def test_category_detection(title, description, expected):
    result = triage(report(title, description))
    assert result.category is expected
    assert result.owning_team == catalog.TEAM_BY_CATEGORY[expected]


def test_no_keywords_falls_back_to_application_with_score_zero():
    match = detect_category("Typo on the About page", "The footer has a spelling mistake.")
    assert match.category is Category.APPLICATION
    assert match.score == 0


def test_memory_leak_is_not_a_security_leak():
    match = detect_category("Memory leak in worker", "Worker memory grows until the process restarts.")
    assert match.category is not Category.SECURITY


# --- Service tiers ------------------------------------------------------------------


@pytest.mark.parametrize(
    "service, tier",
    [("payments", 1), ("payments-api", 1), ("Checkout Service", 1), ("search-indexer", 2), ("wiki", None)],
)
def test_tier_for_service(service, tier):
    assert catalog.tier_for_service(service) == tier


def test_service_found_in_text_when_not_given():
    assert catalog.find_service_in_text("Email and payment confirmations are delayed") == ("payment", 1)
    assert catalog.find_service_in_text("Nothing to see here") is None


# --- Confidence, review and explainability ---------------------------------------------


def test_low_signal_input_needs_human_review():
    result = triage(report(**FOOTER_TYPO))
    assert result.confidence < 0.6
    assert result.needs_human_review is True
    assert any("a human should check" in r for r in result.reasons)


def test_clear_input_scores_higher_than_vague_input():
    assert triage(report(**CHECKOUT_DOWN)).confidence > triage(report(**FOOTER_TYPO)).confidence


@pytest.mark.parametrize("sample", ALL_SAMPLES)
def test_reasons_are_never_empty(sample):
    result = triage(report(**sample))
    assert result.reasons
    assert all(isinstance(r, str) and r.strip() for r in result.reasons)


@pytest.mark.parametrize("sample", ALL_SAMPLES)
def test_first_actions_have_no_duplicates_and_confidence_in_range(sample):
    result = triage(report(**sample))
    assert len(result.first_actions) == len(set(result.first_actions))
    assert 0.0 <= result.confidence <= 1.0


def test_triage_is_deterministic():
    incident = report(**{**CHECKOUT_DOWN, "recent_deploy": True})
    assert triage(incident) == triage(incident)


def test_runbook_checklist_mode_drops_only_the_first_action_and_confidence_reasons():
    incident = report(**{**CHECKOUT_DOWN, "recent_deploy": True})
    full = triage(incident)
    trimmed = triage(incident, runbook_checklist=True)
    dropped = [reason for reason in full.reasons if reason not in trimmed.reasons]
    assert any(reason.startswith("First actions come from") for reason in dropped)
    assert any("consider rolling it back" in reason for reason in dropped)
    assert any(reason.startswith("Confidence 0.") for reason in dropped)
    assert len(dropped) == 3
    assert trimmed.model_dump(exclude={"reasons"}) == full.model_dump(exclude={"reasons"})
