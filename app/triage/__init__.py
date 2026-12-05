"""Triage logic: deterministic rules first, then optional AI refinement."""

from app.triage.engine import triage_incident
from app.triage.rules import triage

__all__ = ["triage", "triage_incident"]
