"""Lookup tables: how critical each service is, who owns each kind of incident,
and the runbook's first steps.

These are data, not logic. Rename a team or add a service here and the rules in
`rules.py` stay the same. All tables are read-only at runtime.
"""

import re
from types import MappingProxyType
from typing import Mapping, Optional, Tuple

from app.models import Category

# --- Service tiers ---------------------------------------------------------
# Tier 1: money or sign-in stops when it breaks. Tier 2: important, not
# revenue-critical. Tier 3: everything else (the default).

TIER_1 = 1
TIER_2 = 2
TIER_3 = 3
DEFAULT_TIER = TIER_3

TIER_LABELS: Mapping[int, str] = MappingProxyType(
    {TIER_1: "business-critical", TIER_2: "important", TIER_3: "standard"}
)

SERVICE_TIERS: Mapping[str, int] = MappingProxyType(
    {
        "payments": TIER_1,
        "payment": TIER_1,
        "checkout": TIER_1,
        "billing": TIER_1,
        "auth": TIER_1,
        "authentication": TIER_1,
        "login": TIER_1,
        "sso": TIER_1,
        "api-gateway": TIER_1,
        "search": TIER_2,
        "notifications": TIER_2,
        "notification": TIER_2,
        "email": TIER_2,
        "messaging": TIER_2,
    }
)

_NAME_TOKENS = re.compile(r"[^a-z0-9]+")
# Longest names first, so "api-gateway" wins over a shorter overlapping name.
_SERVICE_MENTION = re.compile(
    r"\b(?:" + "|".join(re.escape(n) for n in sorted(SERVICE_TIERS, key=len, reverse=True)) + r")\b",
    re.IGNORECASE,
)


def tier_for_service(service: str) -> Optional[int]:
    """Tier of a named service, or None if it is not in the catalog.

    Matches the whole name first ("api-gateway"), then each word in it, so
    "payments-api" and "Checkout Service" are both found. The most critical
    match wins.
    """
    name = service.strip().lower()
    if name in SERVICE_TIERS:
        return SERVICE_TIERS[name]
    tiers = [SERVICE_TIERS[token] for token in _NAME_TOKENS.split(name) if token in SERVICE_TIERS]
    return min(tiers) if tiers else None


def find_service_in_text(text: str) -> Optional[Tuple[str, int]]:
    """The most critical catalog service mentioned in free text, as (name, tier).

    Ties go to the service mentioned first. Returns None if none is mentioned.
    """
    best: Optional[Tuple[str, int]] = None
    for match in _SERVICE_MENTION.finditer(text):
        name = match.group(0).lower()
        tier = SERVICE_TIERS[name]
        if best is None or tier < best[1]:
            best = (name, tier)
    return best


# --- Owning teams ------------------------------------------------------------

TEAM_BY_CATEGORY: Mapping[Category, str] = MappingProxyType(
    {
        Category.DATABASE: "Database Reliability",
        Category.NETWORK: "Network Engineering",
        Category.AUTHENTICATION: "Identity and Access",
        Category.DEPLOYMENT: "Release Engineering",
        Category.PERFORMANCE: "Site Reliability (SRE)",
        Category.INFRASTRUCTURE: "Platform Infrastructure",
        Category.SECURITY: "Security Incident Response",
        Category.THIRD_PARTY: "Integrations and Vendor Management",
        Category.APPLICATION: "Application team (service owner)",
    }
)

# --- Runbook first actions ---------------------------------------------------
# Three concrete steps per category, in the order an on-call engineer should do them.

RUNBOOK_BY_CATEGORY: Mapping[Category, Tuple[str, ...]] = MappingProxyType(
    {
        Category.DATABASE: (
            "Check database health: CPU, connections in use, replication lag and the slow-query log.",
            "Look for long-running queries or locks, and stop the one blocking the others.",
            "If the primary is unhealthy, fail over to a healthy replica using the database runbook.",
        ),
        Category.NETWORK: (
            "Check DNS records, load balancer health checks and TLS certificate expiry dates.",
            "Test the service from outside and inside the network to find where traffic stops.",
            "Review recent firewall, routing or CDN changes.",
        ),
        Category.AUTHENTICATION: (
            "Try a test login yourself and write down the exact error.",
            "Check the identity provider (SSO/OAuth) status and whether signing keys or certificates expired.",
            "Review recent changes to auth config, secrets and session settings.",
        ),
        Category.DEPLOYMENT: (
            "Find the last release: what changed, when, and who shipped it.",
            "Compare error rates before and after the release on the dashboard.",
            "Pause the deploy pipeline so nothing else ships while you investigate.",
        ),
        Category.PERFORMANCE: (
            "Open the latency and error-rate dashboards and find when the slowdown started.",
            "Check CPU, memory and saturation on the slow service and on its dependencies.",
            "Look for a traffic spike, a slow dependency or a config change; scale out if saturated.",
        ),
        Category.INFRASTRUCTURE: (
            "Check host and cluster health: node status, disk space, memory and CPU.",
            "Look for crashing or restarting containers and read their last logs.",
            "Drain or replace unhealthy nodes, and add capacity if resources ran out.",
        ),
        Category.SECURITY: (
            "Keep details out of public channels: open a private incident channel with the security team.",
            "Preserve evidence: do not delete logs, servers or accounts involved.",
            "Contain it: revoke or rotate exposed credentials and block suspicious sources.",
        ),
        Category.THIRD_PARTY: (
            "Check the vendor's status page and support channels for a known incident.",
            "Confirm the failure is on their side: check our outbound error codes and timeouts.",
            "Switch on the fallback or turn off the dependent feature, and open a vendor ticket.",
        ),
        Category.APPLICATION: (
            "Read the error logs and stack traces for the affected service and find the first failure.",
            "Reproduce the problem and note which users, pages or requests are affected.",
            "Check whether a recent code or config change touched this area.",
        ),
    }
)

# --- Actions added by escalation rules ----------------------------------------

DECLARE_INCIDENT = "Declare an incident: open an incident channel and name an incident commander."
CONSIDER_ROLLBACK = "A deploy went out recently: check what changed and consider rolling it back first."
UPDATE_STATUS_PAGE = "Post a status page update: what is affected and when the next update will come."
NOTIFY_STAKEHOLDERS = "Send stakeholders a short update: impact, owner and time of the next update."
