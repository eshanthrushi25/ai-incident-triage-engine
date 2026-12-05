"""FastAPI entry point.

Run locally with:  uvicorn app.main:app --reload
"""

from fastapi import FastAPI

from app import __version__
from app.config import get_settings

app = FastAPI(
    title="AI Incident Triage Engine",
    version=__version__,
    description="Triage IT incidents: severity, owning team and first actions.",
)


@app.get("/health")
def health() -> dict:
    """Liveness check. Reports whether AI enrichment is configured, never the key itself."""
    return {
        "status": "ok",
        "version": __version__,
        "ai_enabled": get_settings().ai_enabled,
    }
