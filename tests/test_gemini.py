import json

import httpx
import pytest

from app.ai import AISuggestion, AIUnavailable, GeminiClient
from app.ai import gemini
from app.ai.suggestion import MAX_ACTION_CHARS, RESPONSE_SCHEMA
from app.models import Category, Severity

KEY = "test-key-NEVER-LEAK-123"
GOOD_ANSWER = {
    "severity": "SEV2",
    "category": None,
    "extra_actions": ["Check the payment provider's status page."],
    "summary": "Checkout is failing for many users.",
}


def reply(answer, status=200) -> httpx.Response:
    """A generateContent response whose text part is `answer` (JSON-encoded if not a string)."""
    text = answer if isinstance(answer, str) else json.dumps(answer)
    return httpx.Response(status, json={"candidates": [{"content": {"parts": [{"text": text}]}}]})


def client_with(handler, key=KEY) -> GeminiClient:
    return GeminiClient(key, "gemini-flash-latest", 5, transport=httpx.MockTransport(handler))


def test_request_uses_header_key_strict_json_and_never_puts_key_in_url():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return reply(GOOD_ANSWER)

    client_with(handler).suggest("hello")
    request = seen[0]
    assert request.method == "POST"
    assert request.url.path == "/v1beta/models/gemini-flash-latest:generateContent"
    assert KEY not in str(request.url)
    assert request.url.query == b""
    assert request.headers["x-goog-api-key"] == KEY
    body = json.loads(request.content)
    assert body["generationConfig"]["responseMimeType"] == "application/json"
    assert body["generationConfig"]["responseSchema"] == RESPONSE_SCHEMA
    assert body["contents"][0]["parts"][0]["text"] == "hello"
    assert "untrusted" in body["systemInstruction"]["parts"][0]["text"]
    assert KEY not in request.content.decode()


def test_valid_answer_is_parsed():
    suggestion = client_with(lambda r: reply(GOOD_ANSWER)).suggest("p")
    assert suggestion.severity is Severity.SEV2
    assert suggestion.category is None
    assert suggestion.extra_actions == ["Check the payment provider's status page."]


def test_thought_parts_are_skipped():
    payload = {
        "candidates": [
            {"content": {"parts": [{"text": "thinking...", "thought": True}, {"text": json.dumps(GOOD_ANSWER)}]}}
        ]
    }
    suggestion = client_with(lambda r: httpx.Response(200, json=payload)).suggest("p")
    assert suggestion.summary == GOOD_ANSWER["summary"]


def _raise(exc_type):
    def handler(request: httpx.Request) -> httpx.Response:
        raise exc_type("boom " + KEY, request=request)

    return handler


@pytest.mark.parametrize(
    "handler, reason",
    [
        (_raise(httpx.ReadTimeout), gemini.TIMED_OUT),
        (_raise(httpx.ConnectTimeout), gemini.TIMED_OUT),
        (_raise(httpx.ConnectError), gemini.NETWORK_ERROR),
        (lambda r: httpx.Response(500, json={"error": {"message": "bad key " + KEY}}), gemini.SERVICE_ERROR),
        (lambda r: httpx.Response(429, text="quota"), gemini.SERVICE_ERROR),
        (lambda r: httpx.Response(200, text="<html>not json</html>"), gemini.INVALID_RESPONSE),
        (lambda r: reply("this is not json"), gemini.INVALID_RESPONSE),
        (lambda r: reply({"severity": "SEV9", "extra_actions": [], "summary": "x"}), gemini.INVALID_RESPONSE),
        (lambda r: reply({"extra_actions": [], "summary": "x", "surprise": 1}), gemini.INVALID_RESPONSE),
        (lambda r: reply({"extra_actions": []}), gemini.INVALID_RESPONSE),
        (lambda r: reply({"extra_actions": [], "summary": "   "}), gemini.INVALID_RESPONSE),
        (lambda r: httpx.Response(200, json={"candidates": []}), gemini.INVALID_RESPONSE),
        (lambda r: httpx.Response(200, json={"promptFeedback": {"blockReason": "SAFETY"}}), gemini.INVALID_RESPONSE),
        (lambda r: httpx.Response(200, content=b"x" * (gemini.MAX_RESPONSE_BYTES + 1)), gemini.INVALID_RESPONSE),
    ],
)
def test_every_failure_becomes_a_safe_ai_unavailable(handler, reason):
    with pytest.raises(AIUnavailable) as info:
        client_with(handler).suggest("p")
    assert info.value.reason == reason
    assert str(info.value) == reason
    assert KEY not in str(info.value)
    assert info.value.__cause__ is None
    assert info.value.__suppress_context__ or info.value.__context__ is None


@pytest.mark.parametrize("key", [None, ""])
def test_missing_key_fails_without_any_request(key):
    calls = []
    client = client_with(lambda r: calls.append(r) or reply(GOOD_ANSWER), key=key)
    with pytest.raises(AIUnavailable) as info:
        client.suggest("p")
    assert info.value.reason == gemini.NOT_CONFIGURED
    assert calls == []


@pytest.mark.parametrize("model", ["../../evil", "model?key=x", "", "a/b"])
def test_model_name_cannot_change_the_url(model):
    with pytest.raises(ValueError):
        GeminiClient(KEY, model)


@pytest.mark.parametrize("bad_key", ["kéy-with-accent", "two words", "key\nwith-newline"])
def test_malformed_key_is_rejected_without_echoing_it(bad_key):
    with pytest.raises(ValueError) as info:
        GeminiClient(bad_key)
    assert bad_key not in str(info.value)


def test_key_with_surrounding_spaces_is_trimmed():
    seen = []
    client = client_with(lambda r: seen.append(r) or reply(GOOD_ANSWER), key="  " + KEY + "\n")
    client.suggest("p")
    assert seen[0].headers["x-goog-api-key"] == KEY


def test_repr_hides_the_key():
    client = GeminiClient(KEY)
    assert KEY not in repr(client)
    assert KEY not in str(client)
    client.close()


def test_answer_text_is_cleaned_and_capped():
    answer = {
        "extra_actions": ["  one\n\ttwo  ", "", "x" * 500, "three", "four"],
        "summary": "line one\nline two",
    }
    suggestion = AISuggestion.model_validate(answer)
    assert suggestion.extra_actions[0] == "one two"
    assert len(suggestion.extra_actions) == 3
    assert len(suggestion.extra_actions[1]) == MAX_ACTION_CHARS
    assert suggestion.summary == "line one line two"


def test_schema_lists_every_severity_and_category():
    props = RESPONSE_SCHEMA["properties"]
    assert props["severity"]["enum"] == [s.value for s in Severity]
    assert props["category"]["enum"] == [c.value for c in Category]
