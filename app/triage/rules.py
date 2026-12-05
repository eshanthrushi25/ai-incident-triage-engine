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
"""

import re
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

# Below this confidence a human should check the result.
LOW_CONFIDENCE = 0.6

# (minimum users affected, severity floor), checked from the top.
USER_THRESHOLDS: Tuple[Tuple[int, Severity], ...] = (
    (10_000, Severity.SEV1),
    (1_000, Severity.SEV2),
    (100, Severity.SEV3),
)


def _phrases(*patterns: str) -> Pattern[str]:
    """Compile phrase patterns into one case-insensitive, whole-word regex.

    Text is whitespace-normalised before matching, so a literal space in a
    pattern matches any run of spaces or line breaks inside one line.
    """
    return re.compile(r"\b(?:" + "|".join(patterns) + r")\b", re.IGNORECASE)


# --- Category keywords --------------------------------------------------------
# Order matters: on a tied score the earlier category wins. APPLICATION is last
# because its words ("error", "bug") are the most generic.

# A regex of words about secrets, not a secret, hence the S105 noqa.
_SECRET = (
    r"(?:credentials?|passwords?|secrets?|api keys?|access keys?|private keys?|tokens?"  # noqa: S105
    r"|customer data|personal data|pii|accounts?)"
)

CATEGORY_PATTERNS: Tuple[Tuple[Category, Pattern[str]], ...] = (
    (
        Category.SECURITY,
        _phrases(
            r"(?:data|security) breach(?:es)?",
            r"unauthori[sz]ed (?:access|logins?|users?|requests?|charges?|transactions?)",
            _SECRET + r" (?:(?:was|were|got|has been|have been) )?(?:leaked|exposed|stolen|compromised|published)",
            r"(?:leaked|exposed|stolen|compromised) " + _SECRET,
            r"exfiltrat(?:ed|ion|ing)",
            r"ransomware",
            r"malware",
            r"phishing",
            r"compromised",
            r"cve-\d{4}-\d{4,}",
            r"vulnerabilit(?:y|ies)",
            r"sql injection",
            r"xss",
            r"cross[- ]site scripting",
            r"ddos",
            r"brute[- ]force",
            r"credential stuffing",
            r"suspicious (?:logins?|activity|traffic|requests?|ips?)(?: attempts)?",
            r"intrusion",
            r"backdoor",
            r"privilege escalation",
            r"account takeovers?",
            r"security incident",
        ),
    ),
    (
        Category.DATABASE,
        _phrases(
            r"databases?",
            r"db",
            r"postgres(?:ql)?",
            r"mysql",
            r"mariadb",
            r"mongo(?:db)?",
            r"dynamodb",
            r"rds",
            r"sql server",
            r"replication lag",
            r"replicas?",
            r"deadlocks?",
            r"connection pool(?: exhausted)?",
            r"queue ?pool",
            r"sqlalchemy",
            r"psycopg2?",
            r"hikari(?:pool|cp)?",
            r"jdbc",
            r"too many connections",
            r"slow quer(?:y|ies)",
            r"query timeouts?",
            r"table locks?",
            r"failover",
        ),
    ),
    (
        Category.AUTHENTICATION,
        _phrases(
            r"log ?ins?",
            r"logged out",
            r"sign ?ins?",
            r"single sign[- ]on",
            r"sso",
            r"oauth2?",
            r"saml",
            r"openid",
            r"password resets?",
            r"passwords?",
            r"2fa",
            r"mfa",
            r"otp",
            r"sessions? (?:expired|expiring|expire)",
            r"401",
            r"403",
            r"unauthenticated",
            r"jwt",
            r"auth tokens?",
            r"access tokens?",
            r"authenticat(?:e|ed|ion|ing)",
            r"identity provider",
            r"idp",
            r"okta",
            r"auth0",
            r"keycloak",
        ),
    ),
    (
        Category.NETWORK,
        _phrases(
            r"dns",
            r"nxdomain",
            r"network(?:ing)?",
            r"packet loss",
            r"connection (?:refused|reset)",
            r"unreachable",
            r"load balancers?",
            r"firewall",
            r"vpn",
            r"cdn",
            r"ssl",
            r"tls",
            r"certificates?",
            r"certs?",
            r"bgp",
            r"routing",
            r"ingress",
            r"bad gateway",
            r"gateway time-?outs?",
            r"502",
            r"504",
        ),
    ),
    (
        Category.DEPLOYMENT,
        _phrases(
            r"deploy(?:s|ed|ing|ments?)?",
            r"releases?",
            r"released",
            r"roll ?outs?",
            r"rolled out",
            r"roll ?backs?",
            r"rolled back",
            r"pipelines?",
            r"build (?:failed|failure|broken)",
            r"ci/cd",
            r"feature flags?",
            r"config(?:uration)? changes?",
            r"migrations?",
            r"hotfix(?:es)?",
            r"new version",
            r"canary",
        ),
    ),
    (
        Category.INFRASTRUCTURE,
        _phrases(
            r"servers?",
            r"nodes?",
            r"kubernetes",
            r"k8s",
            r"pods?",
            r"containers?",
            r"docker",
            r"disk (?:full|space)",
            r"disks?",
            r"out of memory",
            r"oom(?:killed)?",
            r"high cpu",
            r"cpu",
            r"memory",
            r"ec2",
            r"vms?",
            r"virtual machines?",
            r"hosts?",
            r"clusters?",
            r"crash ?loop(?:backoff)?",
            r"storage",
            r"capacity",
            r"autoscal(?:ing|er)",
            r"data ?cent(?:er|re)s?",
            r"availability zones?",
            r"instances?",
        ),
    ),
    (
        Category.THIRD_PARTY,
        _phrases(
            r"third[- ]party",
            r"vendors?",
            r"providers?",
            r"upstream",
            r"external (?:apis?|services?)",
            r"partner apis?",
            r"stripe",
            r"paypal",
            r"razorpay",
            r"adyen",
            r"twilio",
            r"sendgrid",
            r"mailgun",
            r"cloudflare",
            r"(?:aws|azure|gcp|google cloud) outage",
            r"webhooks?",
            r"rate[- ]limited",
        ),
    ),
    (
        Category.PERFORMANCE,
        _phrases(
            r"slow(?:ness|er|ly|ed|ing)?",
            r"high latency",
            r"latency",
            r"time ?outs?",
            r"timed out",
            r"p9[059]",
            r"response times?",
            r"degraded",
            r"degradation",
            r"sluggish",
            r"laggy",
            r"lag",
            r"memory leak",
            r"taking (?:too )?long",
            r"throughput",
            r"queue (?:depth|backlog)",
            r"backlog",
        ),
    ),
    (
        Category.APPLICATION,
        _phrases(
            r"bugs?",
            r"exceptions?",
            r"null ?pointer(?:exception)?",
            r"nullreferenceexception",
            r"stack ?traces?",
            r"5\d\d errors?",
            r"500s",
            r"internal server errors?",
            r"errors?",
            r"crash(?:es|ed|ing)?",
            r"not working",
            r"broken",
            r"broke",
            r"blank page",
            r"white screen",
            r"regression",
            r"unhandled",
        ),
    ),
)

# --- Impact signals -----------------------------------------------------------

_CANT = r"(?:can ?not|can[’']t|unable to|could ?not|couldn[’']t)"

_OUTAGE = _phrases(
    r"down",
    r"outages?",
    r"offline",
    r"unavailable",
    r"unresponsive",
    r"not responding",
    _CANT + r" (?:log ?in|sign ?in|access|connect|check ?out|pay|reach|load|use|place (?:an )?orders?)",
    r"5\d\d errors?",
    r"5\d\ds",
    r"(?:http|status) 5\d\d",
    r"5xx(?: errors?)?",
    r"internal server errors?",
    r"bad gateway",
    r"service unavailable",
    r"gateway time-?outs?",
)

# "down" that is not an outage: "slowed down", "scaled down", "down 20%".
_BENIGN_DOWN = re.compile(
    r"\b(?:slow(?:s|ed|ing)?|scal(?:e|es|ed|ing)|scroll(?:s|ed|ing)?|drill(?:s|ed|ing)?|drop"
    r"|wind(?:s|ing)?|cool(?:s|ed|ing)?|calm(?:s|ed|ing)?|turn(?:s|ed|ing)?|step(?:s|ped|ping)?"
    r"|count(?:s|ed|ing)?|narrow(?:s|ed|ing)?|track(?:s|ed|ing)?) down\b"
    r"|\bdown (?:by )?\d+(?:\.\d+)? ?%",
    re.IGNORECASE,
)

_DATA_LOSS = _phrases(
    r"data loss",
    r"(?:lost|losing) (?:customer |user |production )?data",
    r"data (?:is |was |got )?corrupt(?:ed|ion)?",
    r"corrupt(?:ed|ion)",
    r"(?:deleted|dropped|wiped|truncated) (?:the |a |all )?(?:production |prod |customer |user )?"
    r"(?:data|database|db|tables?|records|rows)",
    r"missing (?:orders|records|transactions|payments|data)",
)

_WIDESPREAD = _phrases(
    r"all (?:users|customers|regions|requests|traffic)",
    r"every (?:user|customer|request|region)",
    r"everyone",
    r"everybody",
    r"nobody can",
    r"no ?one can",
    r"no users? can",
    r"(?:entire|whole) (?:site|app|platform|service|system)",
    r"site[- ]?wide",
    r"globally",
    r"global outage",
    r"complete(?:ly)? (?:down|outage)",
    r"total outage",
    r"100% of",
)

_DEGRADATION = _phrases(
    r"slow(?:ness|er|ly|ed|ing)?",
    r"degraded",
    r"degradation",
    r"intermittent(?:ly)?",
    r"latency",
    r"time ?outs?",
    r"timed out",
    r"elevated (?:error rates?|errors|latency)",
    r"error rates?",
    r"errors?",
    r"failing",
    r"failures?",
    r"not loading",
    r"some (?:users|customers)",
    r"spik(?:e|es|ed|ing)",
    r"partial(?:ly)?",
    r"flaky",
    r"delay(?:s|ed)?",
    r"retr(?:y|ies|ying)",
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
        outage=_found(_OUTAGE, _BENIGN_DOWN.sub(" ", text)),
        data_loss=_found(_DATA_LOSS, text),
        widespread=_found(_WIDESPREAD, text),
        degradation=_found(_DEGRADATION, text),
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
    reasons: List[str] = []
    level = Severity.SEV4.level

    def at_least(floor: Severity, why: str) -> None:
        nonlocal level
        level = min(level, floor.level)
        reasons.append(why)

    for floor, why in extra_floors:
        at_least(floor, why)

    if signals.degradation and not signals.outage:
        at_least(Severity.SEV3, "Signs of degraded service ({}): at least SEV3.".format(_quote(signals.degradation)))
    if signals.outage:
        at_least(Severity.SEV2, "Outage words found ({}): at least SEV2.".format(_quote(signals.outage)))
        if signals.widespread:
            at_least(Severity.SEV1, "The outage looks widespread ({}): SEV1.".format(_quote(signals.widespread)))
    if signals.data_loss:
        at_least(
            Severity.SEV1,
            "Possible data loss ({}): SEV1, because lost data may not be recoverable.".format(
                _quote(signals.data_loss)
            ),
        )
    if report.users_affected is not None:
        for minimum, floor in USER_THRESHOLDS:
            if report.users_affected >= minimum:
                at_least(
                    floor,
                    "{:,} users affected ({:,} or more): at least {}.".format(
                        report.users_affected, minimum, floor.value
                    ),
                )
                break
    if level == Severity.SEV4.level:
        reasons.append("No outage, slowdown, data-loss or user-count signals found: SEV4 (low).")

    if tier == catalog.TIER_1 and level in (2, 3):
        reasons.append(
            "Impact on a tier 1 (business-critical) service: raised one level, SEV{} to SEV{}.".format(level, level - 1)
        )
        level -= 1

    if ai_severity is not None and ai_severity.level < level:
        reasons.append("The AI judged this more severe: raised from SEV{} to {}.".format(level, ai_severity.value))
        level = ai_severity.level

    if report.environment is not Environment.PRODUCTION:
        env = report.environment.value
        if security_phrases:
            reasons.append("Environment is {}, but security issues are not capped there.".format(env))
        elif level < 3:
            reasons.append(
                "Environment is {}, so real customers are not affected: capped at SEV3 (was SEV{}).".format(env, level)
            )
            level = 3

    if security_phrases:
        at_least(Severity.SEV2, "Security incident: at least SEV2, in any environment.")

    if ai_severity is not None and ai_severity.level > level:
        reasons.append(
            "The AI suggested {}, but the rules set a floor of SEV{}: "
            "the AI can raise severity, never lower it.".format(ai_severity.value, level)
        )

    return Severity.from_level(level), reasons


def decide_escalation(
    severity: Severity,
    category: Category,
    tier: int,
    environment: Environment,
) -> Tuple[bool, bool, bool, List[str]]:
    """Who to wake up and who to tell: (page_oncall, notify_stakeholders, update_status_page, reasons)."""
    urgent = severity.level <= 2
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
    elif severity.level <= 2:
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
    elif match.score >= 3:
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
