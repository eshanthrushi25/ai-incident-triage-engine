"""Rule-based triage: pure, deterministic functions with no I/O.

The same report always gets the same result. Every rule that fires adds a
plain-English line to `reasons`, so the on-call engineer can see why each
decision was made. These rules are the safety floor: AI suggestions (passed in
by `app/triage/engine.py`) may raise severity or settle a weak category match,
but they can never lower the severity set here.

How severity is decided, in order:
  1. Start at SEV4. Impact words and user counts raise it ("at least SEVn").
  2. A tier 1 (business-critical) service raises it one more level.
  3. Staging and development are capped at SEV3, unless it is a security issue.
  4. Security issues are always at least SEV2.

The keyword and impact patterns these rules match are in `app/triage/patterns.py`.
"""

from dataclasses import dataclass, replace
from typing import List, Optional, Pattern, Sequence, Tuple

from app.models import (
    Category,
    Environment,
    IncidentReport,
    ReporterRole,
    Severity,
    TriageResult,
    TriageSource,
)
from app.triage import catalog
from app.triage.patterns import BENIGN_DOWN, CATEGORY_PATTERNS, DATA_LOSS, DEGRADATION, OUTAGE, WIDESPREAD

# Below this confidence a human should check the result.
LOW_CONFIDENCE = 0.6
# This many distinct category phrases count as a strong keyword match.
STRONG_MATCH = 3

# (minimum users affected, severity floor), checked from the top.
USER_THRESHOLDS: Tuple[Tuple[int, Severity], ...] = (
    (10_000, Severity.SEV1),
    (1_000, Severity.SEV2),
    (100, Severity.SEV3),
)


# --- Small helpers ------------------------------------------------------------


def _normalise(text: str) -> str:
    """Collapse runs of whitespace to single spaces."""
    return " ".join(text.split())


def _found(pattern: Pattern[str], text: str) -> Tuple[str, ...]:
    """Distinct phrases the pattern matches, lower-cased, in order of first appearance."""
    return tuple(dict.fromkeys(m.group(0).lower() for m in pattern.finditer(text)))


def _quote(phrases: Sequence[str]) -> str:
    """Up to three matched phrases for a reason line: 'down', '500 errors'."""
    return ", ".join("'{}'".format(p) for p in phrases[:3])


# --- Rule steps -----------------------------------------------------------------


@dataclass(frozen=True)
class CategoryMatch:
    """The best-matching category and the phrases that matched it."""

    category: Category
    phrases: Tuple[str, ...]
    score: int
    tied_with: Optional[Category] = None


def detect_category(title: str, description: str) -> CategoryMatch:
    """Pick the category whose keywords best match the report.

    Score = distinct matched phrases, with phrases in the title counted twice.
    Any security phrase makes it a security incident, because the security
    team must be involved whatever else is broken. No match at all gives
    APPLICATION with score 0.
    """
    title, description = _normalise(title), _normalise(description)
    scored: List[CategoryMatch] = []
    for category, pattern in CATEGORY_PATTERNS:
        in_title = _found(pattern, title)
        phrases = tuple(dict.fromkeys(in_title + _found(pattern, description)))
        if phrases:
            scored.append(CategoryMatch(category, phrases, len(phrases) + len(in_title)))
    if not scored:
        return CategoryMatch(Category.APPLICATION, (), 0)
    if scored[0].category is Category.SECURITY:
        return scored[0]
    best = max(scored, key=lambda m: m.score)  # first maximum wins ties
    tied = next((m.category for m in scored if m.score == best.score and m is not best), None)
    return replace(best, tied_with=tied)


@dataclass(frozen=True)
class Signals:
    """Impact phrases found in the report text."""

    outage: Tuple[str, ...]
    data_loss: Tuple[str, ...]
    widespread: Tuple[str, ...]
    degradation: Tuple[str, ...]

    @property
    def any_impact(self) -> bool:
        """True if the text describes any outage, slowdown or data loss."""
        return bool(self.outage or self.data_loss or self.degradation)


def find_signals(text: str) -> Signals:
    """Find outage, data-loss, widespread and degradation phrases in the text."""
    text = _normalise(text)
    return Signals(
        outage=_found(OUTAGE, BENIGN_DOWN.sub(" ", text)),
        data_loss=_found(DATA_LOSS, text),
        widespread=_found(WIDESPREAD, text),
        degradation=_found(DEGRADATION, text),
    )


@dataclass(frozen=True)
class ServiceContext:
    """Which service is affected and how critical it is."""

    name: Optional[str]
    tier: int
    known: bool


def resolve_service(service: Optional[str], text: str) -> Tuple[ServiceContext, str]:
    """Look up the service tier from the named service, or from the report text."""
    if service:
        tier = catalog.tier_for_service(service)
        if tier is None:
            return (
                ServiceContext(service, catalog.DEFAULT_TIER, known=False),
                "Service '{}' is not in the service catalog: treated as tier 3 (standard).".format(service),
            )
        return (
            ServiceContext(service, tier, known=True),
            "Service '{}' is tier {} ({}).".format(service, tier, catalog.TIER_LABELS[tier]),
        )
    found = catalog.find_service_in_text(text)
    if found:
        name, tier = found
        return (
            ServiceContext(name, tier, known=True),
            "No service given, but the report mentions '{}', a tier {} ({}) service.".format(
                name, tier, catalog.TIER_LABELS[tier]
            ),
        )
    return (
        ServiceContext(None, catalog.DEFAULT_TIER, known=False),
        "No service given or mentioned: treated as tier 3 (standard).",
    )


def choose_category(
    match: CategoryMatch,
    recent_deploy: bool,
    ai_category: Optional[Category] = None,
    runbook_category: Optional[Tuple[Category, str]] = None,
) -> Tuple[Category, str]:
    """Final category plus the reason for it (and so the owning team).

    `runbook_category` is (category, runbook title) of the runbook that best
    matches the root cause in raw logs. Runbook keywords are written for log
    lines, so for logs they beat the generic keywords. An AI suggestion only
    replaces a weak keyword match (no keywords, or a tie it breaks). Neither
    can move an incident into or out of 'security': only security keywords
    decide that.
    """
    category, reason = _keyword_category(match, recent_deploy)
    if runbook_category is not None:
        evidence, title = runbook_category
        if evidence is not category and Category.SECURITY not in (evidence, category):
            reason = (
                "Category '{}' from the best-matching runbook ('{}'), which fits the root cause better than "
                "the keywords ('{}'): owned by {}.".format(
                    evidence.value, title, category.value, catalog.TEAM_BY_CATEGORY[evidence]
                )
            )
            category = evidence
    if ai_category is None or ai_category is category:
        return category, reason
    if category is Category.SECURITY:
        return category, reason + " The AI suggested '{}', but security keywords keep it with {}.".format(
            ai_category.value, catalog.TEAM_BY_CATEGORY[Category.SECURITY]
        )
    if ai_category is Category.SECURITY:
        return category, reason + " The AI suggested 'security', but only security keywords can decide that."
    if match.score == 0 or match.tied_with is ai_category:
        return ai_category, "Category '{}' as suggested by the AI, because the keywords were {}: owned by {}.".format(
            ai_category.value, "missing" if match.score == 0 else "tied", catalog.TEAM_BY_CATEGORY[ai_category]
        )
    return category, reason + " The AI suggested '{}', but the keyword match is stronger.".format(ai_category.value)


def _keyword_category(match: CategoryMatch, recent_deploy: bool) -> Tuple[Category, str]:
    """Category from keywords and the recent-deploy flag alone."""
    if match.category is Category.SECURITY:
        team = catalog.TEAM_BY_CATEGORY[Category.SECURITY]
        return Category.SECURITY, "Security keywords found ({}): treated as a security incident, owned by {}.".format(
            _quote(match.phrases), team
        )
    if match.score > 0:
        reason = "Category '{}' (matched {}): owned by {}.".format(
            match.category.value, _quote(match.phrases), catalog.TEAM_BY_CATEGORY[match.category]
        )
        if match.tied_with is not None:
            reason += " It fits '{}' equally well.".format(match.tied_with.value)
        return match.category, reason
    if recent_deploy:
        return Category.DEPLOYMENT, (
            "No category keywords found, but a deploy went out recently: treated as 'deployment', owned by {}.".format(
                catalog.TEAM_BY_CATEGORY[Category.DEPLOYMENT]
            )
        )
    return Category.APPLICATION, "No category keywords found: defaulting to 'application', owned by the {}.".format(
        catalog.TEAM_BY_CATEGORY[Category.APPLICATION]
    )


def assess_severity(
    report: IncidentReport,
    signals: Signals,
    tier: int,
    security_phrases: Tuple[str, ...],
    ai_severity: Optional[Severity] = None,
    extra_floors: Sequence[Tuple[Severity, str]] = (),
) -> Tuple[Severity, List[str]]:
    """Severity from impact signals, user count, service tier, environment and security.

    `extra_floors` are (minimum severity, reason) pairs from other evidence,
    such as error counts in raw logs. They are applied with the impact
    signals, so the tier raise, the staging cap and the security floor still
    apply to them. `ai_severity` can only raise the level. It is applied
    before the staging cap and the security floor, so both still have the
    last word.
    """
    floors = [*extra_floors, *_impact_floors(report, signals)]
    reasons = [why for _, why in floors]
    level = min([Severity.SEV4.level] + [floor.level for floor, _ in floors])
    if level == Severity.SEV4.level:
        reasons.append("No outage, slowdown, data-loss or user-count signals found: SEV4 (low).")

    level, tier_reason = _raise_for_tier(level, tier)
    level, ai_reason = _raise_for_ai(level, ai_severity)
    level, environment_reason = _cap_for_environment(level, report.environment, bool(security_phrases))
    reasons.extend(why for why in (tier_reason, ai_reason, environment_reason) if why)

    if security_phrases:
        level = min(level, Severity.SEV2.level)
        reasons.append("Security incident: at least SEV2, in any environment.")

    if ai_severity is not None and ai_severity.level > level:
        reasons.append(
            "The AI suggested {}, but the rules set a floor of SEV{}: "
            "the AI can raise severity, never lower it.".format(ai_severity.value, level)
        )

    return Severity.from_level(level), reasons


def _impact_floors(report: IncidentReport, signals: Signals) -> List[Tuple[Severity, str]]:
    """Severity minimums from impact words and the user count, each with its reason."""
    floors: List[Tuple[Severity, str]] = []
    if signals.degradation and not signals.outage:
        floors.append(
            (Severity.SEV3, "Signs of degraded service ({}): at least SEV3.".format(_quote(signals.degradation)))
        )
    if signals.outage:
        floors.append((Severity.SEV2, "Outage words found ({}): at least SEV2.".format(_quote(signals.outage))))
        if signals.widespread:
            floors.append(
                (Severity.SEV1, "The outage looks widespread ({}): SEV1.".format(_quote(signals.widespread)))
            )
    if signals.data_loss:
        floors.append(
            (
                Severity.SEV1,
                "Possible data loss ({}): SEV1, because lost data may not be recoverable.".format(
                    _quote(signals.data_loss)
                ),
            )
        )
    user_floor = _user_count_floor(report.users_affected)
    if user_floor is not None:
        floors.append(user_floor)
    return floors


def _user_count_floor(users_affected: Optional[int]) -> Optional[Tuple[Severity, str]]:
    """The severity minimum for the number of users affected, or None below every threshold."""
    if users_affected is None:
        return None
    for minimum, floor in USER_THRESHOLDS:
        if users_affected >= minimum:
            return floor, "{:,} users affected ({:,} or more): at least {}.".format(
                users_affected, minimum, floor.value
            )
    return None


def _raise_for_tier(level: int, tier: int) -> Tuple[int, Optional[str]]:
    """A tier 1 (business-critical) service raises SEV2 and SEV3 by one level."""
    if tier == catalog.TIER_1 and level in (Severity.SEV2.level, Severity.SEV3.level):
        return level - 1, "Impact on a tier 1 (business-critical) service: raised one level, SEV{} to SEV{}.".format(
            level, level - 1
        )
    return level, None


def _raise_for_ai(level: int, ai_severity: Optional[Severity]) -> Tuple[int, Optional[str]]:
    """An AI suggestion may raise the level, never lower it."""
    if ai_severity is not None and ai_severity.level < level:
        return ai_severity.level, "The AI judged this more severe: raised from SEV{} to {}.".format(
            level, ai_severity.value
        )
    return level, None


def _cap_for_environment(level: int, environment: Environment, is_security: bool) -> Tuple[int, Optional[str]]:
    """Staging and development are capped at SEV3, because real customers are not affected.

    Security issues are not capped: a leaked key in staging can still reach production.
    """
    if environment is Environment.PRODUCTION:
        return level, None
    if is_security:
        return level, "Environment is {}, but security issues are not capped there.".format(environment.value)
    if level < Severity.SEV3.level:
        return Severity.SEV3.level, (
            "Environment is {}, so real customers are not affected: capped at SEV3 (was SEV{}).".format(
                environment.value, level
            )
        )
    return level, None


def decide_escalation(
    severity: Severity,
    category: Category,
    tier: int,
    environment: Environment,
) -> Tuple[bool, bool, bool, List[str]]:
    """Who to wake up and who to tell: (page_oncall, notify_stakeholders, update_status_page, reasons)."""
    urgent = severity.level <= Severity.SEV2.level
    is_security = category is Category.SECURITY
    page = urgent
    notify = severity is Severity.SEV1 or (
        severity is Severity.SEV2 and (tier == catalog.TIER_1 or is_security)
    )
    status_page = urgent and environment is Environment.PRODUCTION and not is_security

    reasons = [
        "{}: page the on-call engineer now.".format(severity.value)
        if page
        else "{}: no page needed; handle it in working hours.".format(severity.value)
    ]
    if notify:
        if severity is Severity.SEV1:
            why = "SEV1"
        elif is_security:
            why = "SEV2 security incident"
        else:
            why = "SEV2 on a business-critical service"
        reasons.append("{}: notify stakeholders (leadership, support, affected teams).".format(why))
    if status_page:
        reasons.append("Customers are likely affected in production: update the status page.")
    elif urgent and is_security:
        reasons.append(
            "Security incident: status page wording is agreed with the security team, not posted automatically."
        )
    return page, notify, status_page, reasons


def plan_first_actions(
    severity: Severity,
    category: Category,
    recent_deploy: bool,
    notify_stakeholders: bool,
    update_status_page: bool,
) -> Tuple[List[str], List[str]]:
    """Ordered first actions, and the reasons for the ones added by rules."""
    runbook = list(catalog.RUNBOOK_BY_CATEGORY[category])
    reasons = ["First actions come from the '{}' runbook.".format(category.value)]
    actions: List[str] = []

    if category is Category.SECURITY:
        # The security runbook starts with a private channel, so skip the public one.
        actions.extend(runbook)
    elif severity.level <= Severity.SEV2.level:
        actions.append(catalog.DECLARE_INCIDENT)
    if recent_deploy:
        actions.append(catalog.CONSIDER_ROLLBACK)
        reasons.append("A deploy went out recently: added 'consider rolling it back' as an early action.")
    if category is not Category.SECURITY:
        actions.extend(runbook)
    if update_status_page:
        actions.append(catalog.UPDATE_STATUS_PAGE)
    if notify_stakeholders:
        actions.append(catalog.NOTIFY_STAKEHOLDERS)
    return list(dict.fromkeys(actions)), reasons


def score_confidence(
    match: CategoryMatch,
    signals: Signals,
    service: ServiceContext,
    report: IncidentReport,
) -> Tuple[float, str]:
    """How sure the rules are, from 0 to 1, plus a reason listing what drove it."""
    score = 0.5
    notes: List[str] = []

    if match.score == 0:
        score -= 0.2
        notes.append("no category keywords")
    elif match.score >= STRONG_MATCH:
        score += 0.2
        notes.append("strong category keywords")
    else:
        score += 0.1
        notes.append("some category keywords")
    if match.tied_with is not None:
        score -= 0.1
        notes.append("also fits '{}'".format(match.tied_with.value))
    if signals.any_impact:
        score += 0.15
        notes.append("clear impact words")
    elif report.users_affected is None:
        score -= 0.1
        notes.append("no impact described")
    if service.known:
        score += 0.05
        notes.append("known service")
    if report.users_affected is not None:
        score += 0.05
        notes.append("user count given")
    if report.reporter_role is ReporterRole.MONITORING_ALERT:
        score += 0.05
        notes.append("from a monitoring alert")
    elif report.reporter_role is ReporterRole.CUSTOMER:
        score -= 0.05
        notes.append("customer report, may be vague")

    confidence = round(min(max(score, 0.05), 0.95), 2)
    return confidence, "Confidence {:.2f}: {}.".format(confidence, "; ".join(notes))


def triage(
    report: IncidentReport,
    *,
    ai_severity: Optional[Severity] = None,
    ai_category: Optional[Category] = None,
    extra_floors: Sequence[Tuple[Severity, str]] = (),
    runbook_category: Optional[Tuple[Category, str]] = None,
    runbook_checklist: bool = False,
) -> TriageResult:
    """Triage one incident report with the rules.

    `ai_severity` and `ai_category` are optional AI suggestions (see
    `app/triage/engine.py`). The rules decide how far to trust them, as
    described in `assess_severity` and `choose_category`. `extra_floors` are
    severity minimums from other evidence (see `assess_severity`), and
    `runbook_category` is the category of the best-matching runbook for raw
    logs (see `choose_category`). Without them this is the pure rules result.

    `runbook_checklist` is True for /analyze, whose checklist is cited runbook steps and whose
    confidence belongs to the root cause. The reasons about this result's own `first_actions`
    and confidence score are then left out, so they cannot contradict that report.
    """
    text = "{}\n{}".format(_normalise(report.title), _normalise(report.description))

    match = detect_category(report.title, report.description)
    category, category_reason = choose_category(match, report.recent_deploy, ai_category, runbook_category)
    security_phrases = match.phrases if category is Category.SECURITY else ()
    service, service_reason = resolve_service(report.service, text)
    signals = find_signals(text)

    severity, severity_reasons = assess_severity(
        report, signals, service.tier, security_phrases, ai_severity, extra_floors
    )
    page, notify, status_page, escalation_reasons = decide_escalation(
        severity, category, service.tier, report.environment
    )
    actions, action_reasons = plan_first_actions(
        severity, category, report.recent_deploy, notify, status_page
    )
    confidence, confidence_reason = score_confidence(match, signals, service, report)

    review_reasons: List[str] = []
    if confidence < LOW_CONFIDENCE:
        review_reasons.append(
            "Confidence is below {:.2f}: a human should check this triage.".format(LOW_CONFIDENCE)
        )
    if category is Category.SECURITY:
        review_reasons.append("Security incidents always get a human check.")
    elif ai_category is Category.SECURITY:
        review_reasons.append("The AI sees a possible security angle: a human should check.")

    return TriageResult(
        severity=severity,
        category=category,
        owning_team=catalog.TEAM_BY_CATEGORY[category],
        first_actions=actions,
        page_oncall=page,
        notify_stakeholders=notify,
        update_status_page=status_page,
        reasons=[
            category_reason,
            service_reason,
            *severity_reasons,
            *escalation_reasons,
            *([] if runbook_checklist else [*action_reasons, confidence_reason]),
            *review_reasons,
        ],
        confidence=confidence,
        needs_human_review=bool(review_reasons),
        source=TriageSource.RULES,
    )
