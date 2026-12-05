"""Grounding: only retrieved runbook steps reach the checklist, verbatim, with safe notes."""

import pytest

from app.rag import AIStepChoice, candidate_steps, default_retriever, default_steps, ground_steps
from app.rag.grounding import MAX_CHECKLIST, MAX_NOTE_CHARS, clean_note


@pytest.fixture(scope="module")
def retrieved():
    return default_retriever().search("QueuePool limit reached, connection timed out", top_k=2)


def test_candidates_are_every_retrieved_step_in_order(retrieved):
    candidates = candidate_steps(retrieved)
    expected = [s.step_id for hit in retrieved for s in hit.runbook.steps]
    assert list(candidates) == expected


def test_only_retrieved_step_ids_survive(retrieved):
    candidates = candidate_steps(retrieved)
    first, second = list(candidates)[:2]
    choices = [
        AIStepChoice(second, "Pool shrank after the deploy."),
        AIStepChoice("invented-runbook#1", "made up"),
        AIStepChoice(first, ""),
        AIStepChoice(second, "repeat"),
        AIStepChoice("db-connection-pool#99", "no such step"),
    ]
    grounded, dropped = ground_steps(choices, candidates)
    assert [g.step.step_id for g in grounded] == [second, first]
    assert dropped == 3
    assert grounded[0].note == "Pool shrank after the deploy."
    assert grounded[1].note is None


def test_step_text_is_the_runbook_text_verbatim(retrieved):
    candidates = candidate_steps(retrieved)
    step_id = list(candidates)[1]
    grounded, _ = ground_steps([AIStepChoice(step_id, "")], candidates)
    step, runbook = candidates[step_id]
    assert grounded[0].step.text == step.text
    assert grounded[0].step.text in runbook.text


def test_checklist_is_capped(retrieved):
    candidates = candidate_steps(retrieved)
    choices = [AIStepChoice(step_id, "") for step_id in candidates]
    grounded, dropped = ground_steps(choices, candidates)
    assert len(grounded) == MAX_CHECKLIST
    assert dropped == len(choices) - MAX_CHECKLIST


@pytest.mark.parametrize(
    "note, expected",
    [
        ("The pool shrank right after the deploy.", "The pool shrank right after the deploy."),
        ("Roll back with `kubectl rollout undo` to restore it.", "Roll back with to restore it."),
        ("Run kubectl delete pod -n prod now", None),
        ("then sudo rm -rf /var/lib/data", None),
        ("   ", None),
        ("", None),
        ("unclosed `kubectl get pods", "unclosed"),
    ],
)
def test_notes_are_plain_english_only(note, expected):
    assert clean_note(note) == expected


def test_long_notes_are_cut():
    assert len(clean_note("word " * 200)) <= MAX_NOTE_CHARS


def test_default_checklist_is_the_top_runbook_in_order(retrieved):
    steps = default_steps(retrieved)
    top = retrieved[0].runbook
    assert [s.step for s in steps] == list(top.steps[:MAX_CHECKLIST])
    assert all(s.note is None and s.runbook is top for s in steps)
    assert default_steps([]) == []
