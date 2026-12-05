"""Triage logic: deterministic rules first, AI enrichment later (step 3)."""

from app.triage.rules import triage

__all__ = ["triage"]
