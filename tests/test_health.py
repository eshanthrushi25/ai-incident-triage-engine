from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.main import app

client = TestClient(app)


def test_health_returns_ok():
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert "version" in body
    assert isinstance(body["ai_enabled"], bool)


def test_health_never_leaks_api_key(monkeypatch):
    fake_key = "test-secret-key-123"
    monkeypatch.setenv("GEMINI_API_KEY", fake_key)
    get_settings.cache_clear()
    try:
        response = client.get("/health")
        assert response.json()["ai_enabled"] is True
        assert fake_key not in response.text
    finally:
        get_settings.cache_clear()


def test_ai_disabled_without_key():
    settings = Settings(
        gemini_api_key=None,
        gemini_model="gemini-flash-latest",
        llm_timeout_seconds=10,
        rate_limit_per_minute=30,
    )
    assert settings.ai_enabled is False
