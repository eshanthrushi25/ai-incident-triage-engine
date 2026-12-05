"""HTTP tests for /analyze, /runbooks and the published schema. No test touches the real network."""

import json
from pathlib import Path
from typing import Optional

import httpx
import pytest
from fastapi.testclient import TestClient

from app.ai import AIUnavailable, GeminiClient
from app.analysis import IncidentAnalysis
from app.analysis.models import MAX_LOG_CHARS, RunbookInfo
from app.analysis.schema import schema_text
from app.config import get_settings
from app.main import create_app
from app.models import TriageSource
from app.rag import default_library
from app.triage.engine import default_client
from app.web import MAX_ANALYZE_BODY_BYTES, MAX_BODY_BYTES, RateLimiter, ResultCache
from app.web.security import BASE_HEADERS
from tests.helpers import FakeAnalyzer, FakeClock

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = (ROOT / "app" / "static" / "sample-logs.txt").read_text(encoding="utf-8")
# Shaped like a real Gemini key (AIza + 35 characters), so the redactor knows it if a user pastes it.
KEY = "AIza" + "Sy" + "NEVER-LEAK-test-key".ljust(33, "x")
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"  # glued at runtime so secret scanners do not flag it
GOOD = {"logs": SAMPLE}
AI_ANSWER = {
    "root_cause": "The deploy shrank the DB pool.",
    "steps": [{"step_id": "db-connection-pool#5", "note": "Roll back."}],
}


@pytest.fixture(autouse=True)
def no_ai_key(monkeypatch):
    """Start every test with AI off, so a key on this machine can never cause a real call."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    get_settings.cache_clear()
    default_client.cache_clear()
    yield
    get_settings.cache_clear()
    default_client.cache_clear()


def make_client(limit: int = 100, clock: Optional[FakeClock] = None, **kwargs) -> TestClient:
    """A fresh app with its own limiter and caches, so tests never share state."""
    limiter = RateLimiter(limit, clock=clock or FakeClock())
    return TestClient(create_app(rate_limiter=limiter, **kwargs), client=("203.0.113.9", 50000))


# --- POST /analyze -------------------------------------------------------------------


def test_analyze_returns_a_valid_incident_analysis():
    response = make_client().post("/analyze", json=GOOD)
    assert response.status_code == 200
    result = IncidentAnalysis.model_validate(response.json())
    assert result.schema_version == "incident-analysis/v1"
    assert result.severity.value == "SEV1"
    assert result.category.value == "database"
    assert result.remediation_checklist and result.remediation_checklist[0].citation.runbook_id == "db-connection-pool"


def test_analyze_responses_are_never_cached_and_have_the_csp():
    response = make_client().post("/analyze", json=GOOD)
    assert response.headers["Cache-Control"] == "no-store"
    for name, value in BASE_HEADERS.items():
        assert response.headers[name] == value, name


def test_analyze_takes_optional_context():
    body = dict(GOOD, service="checkout", environment="staging", users_affected=1200, recent_deploy=True)
    response = make_client().post("/analyze", json=body)
    assert response.status_code == 200
    assert response.json()["severity"] == "SEV3"  # staging cap


# --- The published schema ------------------------------------------------------------


def test_schema_file_matches_the_models():
    published = (ROOT / "schemas" / "incident-analysis.v1.json").read_text(encoding="utf-8")
    assert published == schema_text(), (
        "run: .venv/bin/python -m app.analysis.schema > schemas/incident-analysis.v1.json"
    )


def test_schema_endpoint_serves_the_model_schema():
    response = make_client().get("/schema/incident-analysis.json")
    assert response.status_code == 200
    assert response.json() == IncidentAnalysis.model_json_schema()
    assert response.json() == json.loads(schema_text())


def test_schema_is_strict_everywhere():
    schema = IncidentAnalysis.model_json_schema()
    assert schema["additionalProperties"] is False
    for name, definition in schema["$defs"].items():
        if definition.get("type") == "object":
            assert definition["additionalProperties"] is False, name


# --- Validation ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"logs": " " * 100},
        {"logs": "too short"},
        dict(GOOD, environment="prod"),
        dict(GOOD, users_affected=-1),
        [GOOD],
    ],
)
def test_bad_analyze_bodies_get_422(body):
    response = make_client().post("/analyze", json=body)
    assert response.status_code == 422
    for error in response.json()["detail"]:
        assert set(error) == {"loc", "msg", "type"}


def test_analyze_422_never_echoes_input():
    secret_field = "token_" + AWS_KEY
    body = {"logs": "password=hunter2-real " + AWS_KEY, "service": "s" * 101, secret_field: "extra value"}
    response = make_client().post("/analyze", json=body)
    assert response.status_code == 422
    assert AWS_KEY not in response.text
    assert "hunter2" not in response.text and "extra value" not in response.text
    locs = [error["loc"] for error in response.json()["detail"]]
    assert ["body", "service"] in locs
    assert ["body", "(unknown field)"] in locs


# --- Body and log size limits --------------------------------------------------------


def test_analyze_body_over_512_kb_gets_413():
    response = make_client().post(
        "/analyze", content=b"x" * (MAX_ANALYZE_BODY_BYTES + 1), headers={"content-type": "application/json"}
    )
    assert response.status_code == 413
    assert response.json() == {"detail": "Request body is too large."}


def test_analyze_chunked_body_over_the_limit_gets_413():
    def chunks():
        for _ in range(MAX_ANALYZE_BODY_BYTES // 4096 + 2):
            yield b"x" * 4096

    response = make_client().post("/analyze", content=chunks(), headers={"content-type": "application/json"})
    assert response.status_code == 413


def test_100k_characters_of_logs_are_fine():
    logs = (SAMPLE * (100_000 // len(SAMPLE) + 1))[:100_000]
    response = make_client().post("/analyze", json={"logs": logs})
    assert response.status_code == 200
    assert response.json()["noise"]["total_lines"] > 1000


def test_triage_keeps_its_smaller_limit():
    assert MAX_BODY_BYTES < 40 * 1024
    response = make_client().post("/triage", content=b"x" * (40 * 1024), headers={"content-type": "application/json"})
    assert response.status_code == 413


def test_logs_over_the_character_limit_get_422():
    response = make_client().post("/analyze", json={"logs": "a" * (MAX_LOG_CHARS + 1)})
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"] == ["body", "logs"]
    assert response.json()["detail"][0]["type"] == "string_too_long"


# --- Rate limit ----------------------------------------------------------------------


def test_analyze_is_rate_limited():
    client = make_client(limit=1)
    assert client.post("/analyze", json=GOOD).status_code == 200
    blocked = client.post("/analyze", json=GOOD)
    assert blocked.status_code == 429
    assert blocked.headers["Retry-After"] == "60"
    assert blocked.json() == {"detail": "Too many requests. Try again later."}


def test_runbooks_and_schema_are_not_rate_limited():
    client = make_client(limit=1)
    client.post("/analyze", json=GOOD)
    assert client.get("/runbooks").status_code == 200
    assert client.get("/runbooks/disk-full").status_code == 200
    assert client.get("/schema/incident-analysis.json").status_code == 200


# --- Runbooks ------------------------------------------------------------------------


def test_runbook_list_matches_the_repository():
    response = make_client().get("/runbooks")
    assert response.status_code == 200
    runbooks = [RunbookInfo.model_validate(item) for item in response.json()]
    files = sorted(p.stem for p in (ROOT / "runbooks").glob("*.md"))
    assert [r.id for r in runbooks] == files
    assert len(runbooks) == 12
    assert all(r.path == "runbooks/{}.md".format(r.id) and r.steps >= 3 for r in runbooks)


def test_runbook_is_served_as_plain_text_exactly_as_cited():
    response = make_client().get("/runbooks/db-connection-pool")
    assert response.status_code == 200
    assert response.headers["content-type"] == "text/plain; charset=utf-8"
    assert response.text == (ROOT / "runbooks" / "db-connection-pool.md").read_text(encoding="utf-8")
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_every_cited_step_can_be_looked_up():
    client = make_client()
    result = client.post("/analyze", json=GOOD).json()
    for item in result["remediation_checklist"]:
        text = client.get("/runbooks/{}".format(item["citation"]["runbook_id"])).text
        assert item["action"] in text


def test_unknown_runbook_gets_404():
    response = make_client().get("/runbooks/no-such-runbook")
    assert response.status_code == 404
    assert response.json() == {"detail": "Runbook not found."}


@pytest.mark.parametrize(
    "path",
    [
        "/runbooks/DB-CONNECTION-POOL",
        "/runbooks/db-connection-pool.md",
        "/runbooks/%2e%2e",
        "/runbooks/..%2F..%2Fapp%2Fconfig.py",
        "/runbooks/..%2F.env.example",
        "/runbooks/a%00b",
        "/runbooks/" + "a" * 81,
    ],
)
def test_runbook_ids_cannot_reach_other_files(path):
    response = make_client().get(path)
    assert response.status_code in (404, 422)
    assert "GEMINI_API_KEY" not in response.text and "os.getenv" not in response.text
    if response.status_code == 422:
        assert response.json()["detail"][0]["loc"] == ["path", "runbook_id"]


# --- Secrets and the cache -----------------------------------------------------------


def test_api_key_never_appears_in_any_response(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    get_settings.cache_clear()

    def gemini_error(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-goog-api-key"] == KEY
        assert KEY not in request.content.decode("utf-8")
        return httpx.Response(403, json={"error": {"message": "API key {} not valid".format(KEY)}})

    gemini = GeminiClient(KEY, transport=httpx.MockTransport(gemini_error))
    client = make_client(limit=4, ai_client=gemini)
    responses = [
        client.get("/health"),
        client.get("/runbooks"),
        client.get("/schema/incident-analysis.json"),
        client.post("/analyze", json=GOOD),
        client.post("/analyze", json={"logs": SAMPLE + "\nERROR our key " + KEY + " was rejected\n"}),
        client.post("/analyze", json={"logs": KEY}),
        client.post("/analyze", json=GOOD),
        client.post("/analyze", json=GOOD),  # over the limit: 429
    ]
    gemini.close()
    assert responses[0].json()["ai_enabled"] is True
    assert "AI enrichment was unavailable (service error): rules-only result." in responses[3].json()["reasons"]
    assert responses[-1].status_code == 429
    for response in responses:
        assert KEY not in response.text
        assert KEY not in json.dumps(dict(response.headers))


def test_cache_stores_ai_results_only():
    ai = FakeAnalyzer(AI_ANSWER)
    cache = ResultCache()
    client = make_client(ai_client=ai, analysis_cache=cache)
    first = client.post("/analyze", json=GOOD)
    second = client.post("/analyze", json=GOOD)
    assert first.json() == second.json()
    assert first.json()["source"] == TriageSource.AI_RULES.value
    assert ai.calls == 1
    assert len(cache) == 1

    client.post("/analyze", json=dict(GOOD, service="checkout"))
    assert ai.calls == 2


def test_rules_only_and_failed_ai_results_are_not_cached():
    cache = ResultCache()
    make_client(analysis_cache=cache).post("/analyze", json=GOOD)
    assert len(cache) == 0

    down = FakeAnalyzer(error=AIUnavailable("timed out"))
    client = make_client(ai_client=down, analysis_cache=cache)
    for _ in range(2):
        assert client.post("/analyze", json=GOOD).json()["source"] == "rules"
    assert down.calls == 2
    assert len(cache) == 0


def test_runbook_library_is_loaded_once():
    assert default_library() is default_library()
