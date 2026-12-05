"""Endpoint tests for the web layer. No test touches the real network."""

import json
from html.parser import HTMLParser
from typing import Dict, List, Optional

import httpx
import pytest
from fastapi.testclient import TestClient

from app.ai import GeminiClient
from app.analysis import LogAnalysisRequest
from app.config import get_settings
from app.main import STATIC_DIR, create_app
from app.models import IncidentReport, TriageResult, TriageSource
from app.triage.engine import AI_OFF, default_client
from app.web import MAX_BODY_BYTES, RateLimiter, ResultCache
from app.web.security import BASE_HEADERS

from tests.helpers import CountingAI, DownAI, FakeClock

KEY = "test-key-NEVER-LEAK-789"
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"  # glued at runtime so secret scanners do not flag it

CHECKOUT_DOWN = {
    "title": "Checkout is down",
    "description": "Customers get 500 errors when they try to pay. Started 5 minutes ago.",
    "service": "checkout",
    "users_affected": 2500,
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


def make_client(limit: int = 100, clock: Optional[FakeClock] = None, ip: str = "203.0.113.7", **kwargs) -> TestClient:
    """A fresh app with its own limiter and cache, so tests never share state."""
    limiter = RateLimiter(limit, clock=clock or FakeClock())
    return TestClient(create_app(rate_limiter=limiter, **kwargs), client=(ip, 50000))


# --- POST /triage -------------------------------------------------------------------


def test_triage_happy_path_returns_a_full_result():
    response = make_client().post("/triage", json=CHECKOUT_DOWN)
    assert response.status_code == 200
    result = TriageResult.model_validate(response.json())
    assert result.severity.value == "SEV1"
    assert result.page_oncall is True
    assert result.first_actions and result.reasons
    assert result.source is TriageSource.RULES
    assert result.reasons[-1] == AI_OFF


def test_triage_uses_the_ai_client_when_given():
    ai = CountingAI()
    response = make_client(ai_client=ai).post("/triage", json=CHECKOUT_DOWN)
    assert response.status_code == 200
    assert response.json()["source"] == "ai+rules"
    assert ai.calls == 1


@pytest.mark.parametrize(
    "body",
    [
        {"title": "ab", "description": "Customers get 500 errors."},
        {"title": "Checkout is down"},
        {"title": "Checkout is down", "description": "Customers get 500 errors.", "environment": "prod"},
        {"title": "Checkout is down", "description": "Customers get 500 errors.", "users_affected": -1},
        [CHECKOUT_DOWN],
    ],
)
def test_invalid_reports_get_422(body):
    response = make_client().post("/triage", json=body)
    assert response.status_code == 422
    for error in response.json()["detail"]:
        assert set(error) == {"loc", "msg", "type"}


def test_422_never_echoes_what_was_sent():
    secret_text = "password=hunter2-real {}".format(AWS_KEY)
    body = {
        "title": "Checkout is down",
        "description": secret_text + " " + "x" * 5000,  # too long
        "service": "s" * 101,  # too long
        "token_" + AWS_KEY: "extra field with a secret name",
    }
    response = make_client().post("/triage", json=body)
    assert response.status_code == 422
    text = response.text
    assert AWS_KEY not in text
    assert "hunter2" not in text
    assert "extra field" not in text
    locs = [error["loc"] for error in response.json()["detail"]]
    assert ["body", "description"] in locs
    assert ["body", "(unknown field)"] in locs


def test_malformed_json_gets_422_without_details():
    response = make_client().post(
        "/triage", content=b'{"title": "' + AWS_KEY.encode() + b'", ', headers={"content-type": "application/json"}
    )
    assert response.status_code == 422
    assert AWS_KEY not in response.text
    assert response.json()["detail"][0]["type"] == "json_invalid"


# --- Body size cap ------------------------------------------------------------------


def test_body_over_the_cap_gets_413():
    response = make_client().post(
        "/triage", content=b"x" * (MAX_BODY_BYTES + 1), headers={"content-type": "application/json"}
    )
    assert response.status_code == 413
    assert response.json() == {"detail": "Request body is too large."}


def test_chunked_body_over_the_cap_gets_413():
    def chunks():
        for _ in range(MAX_BODY_BYTES // 1024 + 2):
            yield b"x" * 1024

    response = make_client().post("/triage", content=chunks(), headers={"content-type": "application/json"})
    assert response.status_code == 413


def test_largest_valid_report_fits_under_the_cap():
    body = dict(CHECKOUT_DOWN, title="t" * 200, description="é" * 5000, service="s" * 100)
    response = make_client().post("/triage", json=body)
    assert response.status_code == 200


# --- Rate limit ---------------------------------------------------------------------


def test_rate_limit_returns_429_with_retry_after():
    clock = FakeClock()
    client = make_client(limit=2, clock=clock)
    assert client.post("/triage", json=CHECKOUT_DOWN).status_code == 200
    clock.advance(15)
    assert client.post("/triage", json=CHECKOUT_DOWN).status_code == 200

    blocked = client.post("/triage", json=CHECKOUT_DOWN)
    assert blocked.status_code == 429
    assert blocked.headers["Retry-After"] == "45"
    assert blocked.json() == {"detail": "Too many requests. Try again later."}
    assert blocked.headers["Content-Security-Policy"] == BASE_HEADERS["Content-Security-Policy"]

    clock.advance(45)
    assert client.post("/triage", json=CHECKOUT_DOWN).status_code == 200


def test_rate_limit_counts_invalid_requests_too():
    client = make_client(limit=1)
    assert client.post("/triage", json={"title": "x"}).status_code == 422
    assert client.post("/triage", json=CHECKOUT_DOWN).status_code == 429


def test_rate_limit_is_per_client_ip():
    limiter = RateLimiter(1, clock=FakeClock())
    app = create_app(rate_limiter=limiter)
    first = TestClient(app, client=("198.51.100.1", 50000))
    second = TestClient(app, client=("198.51.100.2", 50000))
    assert first.post("/triage", json=CHECKOUT_DOWN).status_code == 200
    assert first.post("/triage", json=CHECKOUT_DOWN).status_code == 429
    assert second.post("/triage", json=CHECKOUT_DOWN).status_code == 200


def proxied_client(hops: int, limit: int = 1) -> TestClient:
    """A client behind `hops` trusted proxies. The socket peer is the last proxy, as on Cloud Run."""
    app = create_app(rate_limiter=RateLimiter(limit, clock=FakeClock()), trusted_proxy_hops=hops)
    return TestClient(app, client=("10.0.0.1", 50000))


def forwarded(value: str) -> Dict[str, str]:
    return {"X-Forwarded-For": value}


def test_forged_forwarded_for_does_not_reset_the_limit():
    """Cloud Run appends the real IP last; entries to its left come from the caller and are ignored."""
    client = proxied_client(hops=1)
    assert client.post("/triage", json=CHECKOUT_DOWN, headers=forwarded("198.51.100.1")).status_code == 200
    forged = forwarded("203.0.113.66, 198.51.100.1")
    assert client.post("/triage", json=CHECKOUT_DOWN, headers=forged).status_code == 429
    assert client.post("/triage", json=CHECKOUT_DOWN, headers=forwarded("198.51.100.2")).status_code == 200


def test_forwarded_for_split_across_header_lines_still_uses_the_last_entry():
    client = proxied_client(hops=1)
    assert client.post("/triage", json=CHECKOUT_DOWN, headers=forwarded("198.51.100.1")).status_code == 200
    two_lines = [("X-Forwarded-For", "203.0.113.66"), ("X-Forwarded-For", "198.51.100.1")]
    response = client.post("/triage", json=CHECKOUT_DOWN, headers=httpx.Headers(two_lines))
    assert response.status_code == 429


def test_two_proxy_hops_use_the_second_entry_from_the_right():
    """Behind a load balancer and Cloud Run, the client is second from the right; the LB's IP is last."""
    client = proxied_client(hops=2)
    assert client.post("/triage", json=CHECKOUT_DOWN, headers=forwarded("198.51.100.1, 10.9.9.9")).status_code == 200
    forged = forwarded("203.0.113.66, 198.51.100.1, 10.9.9.9")
    assert client.post("/triage", json=CHECKOUT_DOWN, headers=forged).status_code == 429


def test_forwarded_for_is_ignored_without_a_trusted_proxy():
    """Locally (hops 0) the header is pure client input, so the socket peer is the key."""
    client = proxied_client(hops=0)
    assert client.post("/triage", json=CHECKOUT_DOWN, headers=forwarded("198.51.100.1")).status_code == 200
    assert client.post("/triage", json=CHECKOUT_DOWN, headers=forwarded("198.51.100.2")).status_code == 429


def test_missing_forwarded_for_falls_back_to_the_socket_peer():
    client = proxied_client(hops=1)
    assert client.post("/triage", json=CHECKOUT_DOWN).status_code == 200
    assert client.post("/triage", json=CHECKOUT_DOWN, headers=forwarded("")).status_code == 429


@pytest.mark.parametrize("raw, hops", [("1", 1), ("2", 2), ("0", 0), ("", 0), ("abc", 0), ("-1", 0), ("9", 0)])
def test_proxy_hops_come_from_settings(monkeypatch, raw, hops):
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", raw)
    get_settings.cache_clear()
    assert create_app().state.trusted_proxy_hops == hops


def test_health_and_page_are_not_rate_limited():
    client = make_client(limit=1)
    client.post("/triage", json=CHECKOUT_DOWN)
    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 200


def test_default_limit_comes_from_settings(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "7")
    get_settings.cache_clear()
    assert create_app().state.rate_limiter.limit == 7


# --- Result cache -------------------------------------------------------------------


def test_cache_hit_skips_the_ai_client():
    ai = CountingAI()
    client = make_client(ai_client=ai)
    first = client.post("/triage", json=CHECKOUT_DOWN)
    second = client.post("/triage", json=CHECKOUT_DOWN)
    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()
    assert ai.calls == 1

    client.post("/triage", json=dict(CHECKOUT_DOWN, users_affected=3000))
    assert ai.calls == 2


def test_cache_entries_expire():
    clock = FakeClock()
    ai = CountingAI()
    client = make_client(ai_client=ai, result_cache=ResultCache(ttl_seconds=60, clock=clock))
    client.post("/triage", json=CHECKOUT_DOWN)
    clock.advance(61)
    client.post("/triage", json=CHECKOUT_DOWN)
    assert ai.calls == 2


def test_ai_failures_are_not_cached():
    ai = DownAI()
    cache = ResultCache()
    client = make_client(ai_client=ai, result_cache=cache)
    for _ in range(2):
        assert client.post("/triage", json=CHECKOUT_DOWN).json()["source"] == "rules"
    assert ai.calls == 2
    assert len(cache) == 0


def test_rules_only_results_are_not_cached():
    cache = ResultCache()
    make_client(result_cache=cache).post("/triage", json=CHECKOUT_DOWN)
    assert len(cache) == 0


# --- Security headers ---------------------------------------------------------------


REQUESTS = [
    ("get", "/", None),
    ("get", "/health", None),
    ("get", "/static/app.js", None),
    ("get", "/static/styles.css", None),
    ("get", "/missing-page", None),
    ("post", "/triage", CHECKOUT_DOWN),
    ("post", "/triage", {"title": "x"}),
]


@pytest.mark.parametrize("method, path, body", REQUESTS)
def test_security_headers_on_every_response(method, path, body):
    client = make_client()
    response = client.post(path, json=body) if method == "post" else client.get(path)
    for name, value in BASE_HEADERS.items():
        assert response.headers[name] == value, name
    if path == "/triage":
        assert response.headers["Cache-Control"] == "no-store"
    else:
        assert "no-store" not in response.headers.get("Cache-Control", "")


def test_csp_is_strict():
    csp = make_client().get("/").headers["Content-Security-Policy"]
    directives = dict(part.strip().split(" ", 1) for part in csp.split(";"))
    assert directives["default-src"] == "'none'"
    assert directives["script-src"] == "'self'"
    assert directives["style-src"] == "'self'"
    assert directives["frame-ancestors"] == "'none'"
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp


def test_server_errors_are_generic_and_still_have_headers():
    class BrokenCache(ResultCache):
        def get(self, key):
            raise RuntimeError("boom " + KEY)

    client = TestClient(
        create_app(rate_limiter=RateLimiter(100), result_cache=BrokenCache()), raise_server_exceptions=False
    )
    response = client.post("/triage", json=CHECKOUT_DOWN)
    assert response.status_code == 500
    assert response.json() == {"detail": "Internal server error."}
    assert KEY not in response.text
    assert response.headers["Content-Security-Policy"] == BASE_HEADERS["Content-Security-Policy"]
    assert response.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("path", ["/", "/health"])
def test_head_requests_work_for_uptime_checks(path):
    response = make_client().head(path)
    assert response.status_code == 200
    assert response.headers["X-Frame-Options"] == "DENY"


def test_interactive_docs_are_off():
    client = make_client()
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404


# --- The page -----------------------------------------------------------------------


class PageParser(HTMLParser):
    """Collects what the accessibility and CSP checks need from the page."""

    def __init__(self) -> None:
        super().__init__()
        self.scripts: List[Dict[str, Optional[str]]] = []
        self.controls: List[Dict[str, Optional[str]]] = []
        self.label_targets: List[str] = []
        self.inline_script = False
        self.attrs_seen: List[str] = []
        self.live_regions: List[str] = []
        self.has_style_tag = False
        self.html_lang: Optional[str] = None
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        self.attrs_seen.extend(attributes)
        if tag == "html":
            self.html_lang = attributes.get("lang")
        if tag == "script":
            self.scripts.append(attributes)
            self._in_script = True
        if tag == "style":
            self.has_style_tag = True
        if tag in ("input", "select", "textarea"):
            self.controls.append(attributes)
        if tag == "label" and attributes.get("for"):
            self.label_targets.append(attributes["for"])
        if attributes.get("aria-live"):
            self.live_regions.append(attributes["aria-live"])

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script and data.strip():
            self.inline_script = True


def parse_page(html: str) -> PageParser:
    parser = PageParser()
    parser.feed(html)
    return parser


def test_page_is_served_with_the_csp_and_no_inline_code():
    response = make_client().get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "script-src 'self'" in response.headers["Content-Security-Policy"]
    page = parse_page(response.text)
    assert page.scripts and all(script.get("src", "").startswith("/static/") for script in page.scripts)
    assert not page.inline_script
    assert not page.has_style_tag
    assert "style" not in page.attrs_seen
    assert not [name for name in page.attrs_seen if name.startswith("on")]


def test_page_is_accessible_by_construction():
    page = parse_page(make_client().get("/").text)
    assert page.html_lang == "en"
    assert page.live_regions == ["polite"]
    ids = [control.get("id") for control in page.controls]
    assert ids and all(ids)
    assert sorted(ids) == sorted(page.label_targets), "every form control needs a <label for>"


def test_page_assets_are_served():
    client = make_client()
    for path, kind in (("/static/app.js", "javascript"), ("/static/styles.css", "css"), ("/static/favicon.svg", "svg")):
        response = client.get(path)
        assert response.status_code == 200, path
        assert kind in response.headers["content-type"], path


def test_only_the_short_status_line_is_announced():
    """The whole report is not a live region (a wall of text); a one-line role=status is."""
    html = make_client().get("/").text
    assert '<p id="status" class="visually-hidden" role="status" aria-live="polite"></p>' in html
    assert '<div id="result" aria-busy="false">' in html
    assert '<h2 id="result-heading" tabindex="-1">' in html


def test_runbook_links_open_safely_in_a_new_tab():
    script = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    assert 'link.target = "_blank";' in script
    assert 'link.rel = "noopener noreferrer";' in script
    assert "(opens in a new tab)" in script


def test_script_never_uses_innerhtml_or_eval():
    script = (STATIC_DIR / "app.js").read_text(encoding="utf-8")
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert banned not in script, banned
    assert "textContent" in script


def test_page_form_fields_match_the_api_model():
    page = parse_page(make_client().get("/").text)
    assert {control.get("name") for control in page.controls} == set(LogAnalysisRequest.model_fields)


# --- The API key never shows up -----------------------------------------------------


def test_api_key_never_appears_in_any_response(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    get_settings.cache_clear()

    def gemini_error(request: httpx.Request) -> httpx.Response:
        assert request.headers["x-goog-api-key"] == KEY
        return httpx.Response(403, json={"error": {"message": "API key {} not valid".format(KEY)}})

    gemini = GeminiClient(KEY, transport=httpx.MockTransport(gemini_error))
    client = make_client(limit=5, ai_client=gemini)
    responses = [
        client.get("/"),
        client.get("/health"),
        client.get("/static/app.js"),
        client.get("/openapi.json"),
        client.post("/triage", json=CHECKOUT_DOWN),
        client.post("/triage", json={"title": KEY, "description": "short"}),
        client.post("/triage", json=dict(CHECKOUT_DOWN, description="Our key " + KEY + " stopped working.")),
    ]
    responses += [client.post("/triage", json=CHECKOUT_DOWN) for _ in range(3)]  # the last one is a 429
    assert responses[1].json()["ai_enabled"] is True
    assert responses[4].json()["reasons"][-1] == "AI enrichment was unavailable (service error): rules-only result."
    assert responses[-1].status_code == 429
    for response in responses:
        assert KEY not in response.text
        assert KEY not in json.dumps(dict(response.headers))
    gemini.close()
