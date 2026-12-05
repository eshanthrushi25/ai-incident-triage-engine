import pytest

from app.models import IncidentReport, TriageResult, TriageSource
from app.triage import triage
from app.web import ResultCache, cache_key

from tests.helpers import FakeClock

REPORT = dict(title="Checkout is down", description="Customers get 500 errors when they try to pay.")


def result_for(**fields) -> TriageResult:
    return triage(IncidentReport(**fields)).model_copy(update={"source": TriageSource.AI_RULES})


def test_key_is_a_hash_and_never_holds_report_text():
    key = cache_key(IncidentReport(**REPORT))
    assert len(key) == 64 and all(ch in "0123456789abcdef" for ch in key)
    assert "Checkout" not in key


def test_key_is_stable_and_covers_every_field():
    base = cache_key(IncidentReport(**REPORT))
    assert cache_key(IncidentReport(**REPORT)) == base
    assert cache_key(IncidentReport(**dict(REPORT, title="  Checkout is down  "))) == base  # trimmed first
    for change in (
        dict(title="Checkout is DOWN"),
        dict(service="checkout"),
        dict(environment="staging"),
        dict(users_affected=10),
        dict(recent_deploy=True),
        dict(reporter_role="customer"),
    ):
        assert cache_key(IncidentReport(**dict(REPORT, **change))) != base, change


def test_get_returns_a_copy_of_what_was_stored():
    cache = ResultCache(clock=FakeClock())
    stored = result_for(**REPORT)
    cache.put("k", stored)
    first = cache.get("k")
    assert first == stored and first is not stored
    first.first_actions.append("tampered")
    assert cache.get("k") == stored


def test_entries_expire_after_the_ttl():
    clock = FakeClock()
    cache = ResultCache(ttl_seconds=10, clock=clock)
    cache.put("k", result_for(**REPORT))
    clock.advance(9.9)
    assert cache.get("k") is not None
    clock.advance(0.1)
    assert cache.get("k") is None
    assert len(cache) == 0


def test_least_recently_used_entry_is_evicted_first():
    cache = ResultCache(max_entries=2, clock=FakeClock())
    cache.put("a", result_for(**REPORT))
    cache.put("b", result_for(**REPORT))
    cache.get("a")  # "a" is now the most recently used
    cache.put("c", result_for(**REPORT))
    assert cache.get("b") is None
    assert cache.get("a") is not None and cache.get("c") is not None
    assert len(cache) == 2


def test_clear_empties_the_cache():
    cache = ResultCache(clock=FakeClock())
    cache.put("a", result_for(**REPORT))
    cache.clear()
    assert len(cache) == 0


@pytest.mark.parametrize("kwargs", [dict(max_entries=0), dict(ttl_seconds=0)])
def test_invalid_settings_are_rejected(kwargs):
    with pytest.raises(ValueError):
        ResultCache(**kwargs)
