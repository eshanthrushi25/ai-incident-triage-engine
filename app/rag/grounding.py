"""Check every remediation step against the retrieved runbooks before anyone sees it.

Grounding rules, all enforced in code (not just asked of the AI):
  * A step is kept only if it cites a step ID from the runbooks retrieved for
    this incident. Unknown, invented or repeated IDs are dropped and counted.
  * The checklist shows the runbook step text verbatim, so every command on
    screen is a command a person wrote in a runbook. The AI never writes one.
  * The AI's short note on a step loses anything inside backticks; a note that
    still looks like a shell command is dropped. Notes are plain English only.
  * With no AI, or when no AI step survives, the checklist is the top
    runbook's steps in order, so it is never empty and never uncited.
"""

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from app.ai.suggestion import clean_text
from app.rag.retriever import Retrieved
from app.rag.runbooks import Runbook, RunbookStep

MAX_CHECKLIST = 8
MAX_NOTE_CHARS = 200

_BACKTICK_SPAN = re.compile(r"`[^`]*`?")
_SHELL_LIKE = re.compile(
    r"(?:^|[\s;|&(])(?:sudo|kubectl|psql|mysql|curl|wget|rm|ssh|scp|docker|helm|gcloud|aws|az|systemctl"
    r"|openssl|nc|dig|nslookup|find|du|df|kill|pkill|chmod|chown|terraform|redis-cli)\s+[-\w/.<$]",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class AIStepChoice:
    """One step the AI picked: a citation ID and an optional short note."""

    step_id: str
    note: str = ""


@dataclass(frozen=True)
class GroundedStep:
    """A checklist step that passed grounding: runbook text, its runbook and an optional note."""

    step: RunbookStep
    runbook: Runbook
    note: Optional[str]


def candidate_steps(retrieved: Sequence[Retrieved]) -> Dict[str, Tuple[RunbookStep, Runbook]]:
    """Every step of the retrieved runbooks, by citation ID, in retrieval order."""
    candidates: Dict[str, Tuple[RunbookStep, Runbook]] = {}
    for hit in retrieved:
        for step in hit.runbook.steps:
            candidates[step.step_id] = (step, hit.runbook)
    return candidates


def clean_note(note: str) -> Optional[str]:
    """A safe, plain-English note: backtick spans removed, shell-like text refused, length capped."""
    text = clean_text(_BACKTICK_SPAN.sub(" ", note or ""), MAX_NOTE_CHARS)
    if not text or _SHELL_LIKE.search(text):
        return None
    return text


def ground_steps(
    choices: Sequence[AIStepChoice],
    candidates: Dict[str, Tuple[RunbookStep, Runbook]],
    limit: int = MAX_CHECKLIST,
) -> Tuple[List[GroundedStep], int]:
    """Keep the AI's choices that cite a retrieved step, in the AI's order. Returns (steps, dropped)."""
    grounded: List[GroundedStep] = []
    seen = set()
    dropped = 0
    for choice in choices:
        hit = candidates.get(choice.step_id)
        if hit is None or choice.step_id in seen or len(grounded) >= limit:
            dropped += 1
            continue
        seen.add(choice.step_id)
        step, runbook = hit
        grounded.append(GroundedStep(step, runbook, clean_note(choice.note)))
    return grounded, dropped


def default_steps(retrieved: Sequence[Retrieved], limit: int = MAX_CHECKLIST) -> List[GroundedStep]:
    """The top runbook's steps, in order, with no notes. Empty only if nothing was retrieved."""
    if not retrieved:
        return []
    top = retrieved[0].runbook
    return [GroundedStep(step, top, None) for step in top.steps[:limit]]
